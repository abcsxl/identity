using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.TenantManagement;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户管理服务实现。
/// </summary>
public sealed class TenantManagementService : ITenantManagementService
{
    private readonly IdentityDbContext _dbContext;

    /// <summary>构造函数。</summary>
    public TenantManagementService(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    /// <inheritdoc />
    public async Task<Tenant> CreateAsync(string realm, string displayName, string? description, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(realm))
            throw new AuthOperationException("INVALID_REALM", "租户标识不能为空。");
        if (string.IsNullOrWhiteSpace(displayName))
            throw new AuthOperationException("INVALID_DISPLAY_NAME", "租户名称不能为空。");

        var normalizedRealm = realm.Trim().ToLowerInvariant();
        if (!System.Text.RegularExpressions.Regex.IsMatch(normalizedRealm, "^[a-z0-9][a-z0-9-]{1,62}$"))
            throw new AuthOperationException("INVALID_REALM", "租户标识仅支持小写字母、数字与中划线，长度 2-63。");

        var exists = await _dbContext.Tenants.AnyAsync(x => x.Realm.ToLower() == normalizedRealm, cancellationToken);
        if (exists)
            throw new AuthOperationException("TENANT_EXISTS", "租户标识已存在。", 409);

        var tenant = Tenant.Create(normalizedRealm, displayName, description);
        _dbContext.Tenants.Add(tenant);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return tenant;
    }

    /// <inheritdoc />
    public async Task<Tenant> UpdateAsync(Guid tenantId, string displayName, string? description, bool isEnabled, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken);
        if (tenant is null)
            throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        if (string.Equals(tenant.Realm, "system", StringComparison.OrdinalIgnoreCase) && !isEnabled)
            throw new AuthOperationException("SYSTEM_TENANT_PROTECTED", "系统租户不允许停用。", 409);

        tenant.Update(displayName, description, isEnabled);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return tenant;
    }
}
