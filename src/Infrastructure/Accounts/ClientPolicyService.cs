using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 客户端渠道策略服务实现：默认公开渠道拒绝后台账号，Service 渠道仅允许 client_credentials。
/// </summary>
public sealed class ClientPolicyService : IClientPolicyService
{
    private readonly IdentityDbContext _dbContext;
    private readonly UserManager<ApplicationUser> _userManager;

    /// <summary>构造函数。</summary>
    public ClientPolicyService(IdentityDbContext dbContext, UserManager<ApplicationUser> userManager)
    {
        _dbContext = dbContext;
        _userManager = userManager;
    }

    /// <inheritdoc />
    public async Task<TenantClientPolicy?> FindAsync(string clientId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(clientId))
            return null;
        return await _dbContext.TenantClientPolicies
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.ClientId == clientId, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<TenantClientPolicy> GetEffectiveAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default)
    {
        var policy = await FindAsync(clientId, cancellationToken);
        if (policy is not null && policy.TenantId == tenantId)
            return policy;

        // 未配置策略或租户不匹配时按最严格的公开渠道处理，避免遗漏配置导致后台账号可走 C 端渠道。
        return TenantClientPolicy.Create(tenantId, clientId, ClientChannel.Public, allowBackendAccounts: false);
    }

    /// <inheritdoc />
    public async Task<bool> IsBackendAccountAsync(ApplicationUser user, CancellationToken cancellationToken = default)
    {
        if (user.IsBackendAccount)
            return true;
        return await _userManager.IsInRoleAsync(user, "platform_admin") || await _userManager.IsInRoleAsync(user, "tenant_admin");
    }

    /// <inheritdoc />
    public async Task EnsureUserLoginChannelAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default)
    {
        var policy = await GetEffectiveAsync(tenantId, clientId, cancellationToken);
        if (policy.Channel == ClientChannel.Service)
            throw new AuthOperationException("CLIENT_CHANNEL_FORBIDDEN", "服务端客户端不允许用户登录。", 403);
    }

    /// <inheritdoc />
    public async Task EnsureUserLoginAllowedAsync(Guid tenantId, string clientId, ApplicationUser user, CancellationToken cancellationToken = default)
    {
        var policy = await GetEffectiveAsync(tenantId, clientId, cancellationToken);
        if (policy.Channel == ClientChannel.Service)
            throw new AuthOperationException("CLIENT_CHANNEL_FORBIDDEN", "服务端客户端不允许用户登录。", 403);
        if (!policy.AllowBackendAccounts && await IsBackendAccountAsync(user, cancellationToken))
            throw new AuthOperationException("BACKEND_ACCOUNT_FORBIDDEN", "后台账号禁止通过该客户端登录。", 403);
    }

    /// <inheritdoc />
    public async Task EnsureClientCredentialsAllowedAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default)
    {
        var policy = await GetEffectiveAsync(tenantId, clientId, cancellationToken);
        if (policy.Channel != ClientChannel.Service)
            throw new AuthOperationException("CLIENT_CHANNEL_FORBIDDEN", "仅服务端客户端允许使用 client_credentials。", 403);
    }
}
