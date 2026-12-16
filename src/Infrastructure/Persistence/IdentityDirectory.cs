using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

namespace abcsxl.identity.Infrastructure.Persistence;

/// <summary>
/// 基于 IdentityDbContext 的认证目录只读查询实现。
/// </summary>
public class IdentityDirectory : IIdentityDirectory
{
    private readonly IdentityDbContext _dbContext;
    private readonly UserManager<ApplicationUser> _userManager;

    /// <summary>构造函数。</summary>
    public IdentityDirectory(IdentityDbContext dbContext, UserManager<ApplicationUser> userManager)
    {
        _dbContext = dbContext;
        _userManager = userManager;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Tenant>> GetTenantsAsync(CancellationToken cancellationToken = default)
    {
        return await _dbContext.Tenants.AsNoTracking().OrderBy(x => x.CreatedAt).ToListAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task<Tenant?> FindTenantByRealmAsync(string realm, CancellationToken cancellationToken = default)
    {
        return await _dbContext.Tenants.AsNoTracking().FirstOrDefaultAsync(x => x.Realm == realm, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<Guid?> FindTenantIdByClientIdAsync(string clientId, CancellationToken cancellationToken = default)
    {
        // 直接投影 OpenIddict 应用上的租户影子属性，避免 AsNoTracking 下 Entry 取不到影子值。
        return await _dbContext.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>()
            .Where(x => x.ClientId == clientId)
            .Select(x => EF.Property<Guid?>(x, "TenantId"))
            .FirstOrDefaultAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task<ApplicationUser?> FindUserByNameAsync(Guid tenantId, string userName, CancellationToken cancellationToken = default)
    {
        var normalized = _userManager.NormalizeName(userName);
        return await _dbContext.Users.FirstOrDefaultAsync(
            x => x.TenantId == tenantId && x.NormalizedUserName == normalized,
            cancellationToken);
    }

    /// <inheritdoc />
    public async Task<ApplicationUser?> FindUserByIdAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        return await _dbContext.Users.FirstOrDefaultAsync(x => x.Id == userId, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<ApplicationUser?> FindUserByPhoneAsync(Guid tenantId, string phoneNumber, CancellationToken cancellationToken = default)
    {
        return await _dbContext.Users.FirstOrDefaultAsync(
            x => x.TenantId == tenantId && x.PhoneNumber == phoneNumber,
            cancellationToken);
    }

    /// <inheritdoc />
    public async Task<ApplicationUser?> FindUserByLoginAsync(Guid tenantId, string loginProvider, string providerKey, CancellationToken cancellationToken = default)
    {
        return await (from login in _dbContext.UserLogins
                      join user in _dbContext.Users on login.UserId equals user.Id
                      where user.TenantId == tenantId && login.LoginProvider == loginProvider && login.ProviderKey == providerKey
                      select user).FirstOrDefaultAsync(cancellationToken);
    }
}
