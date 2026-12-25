using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 预置角色与权限初始化服务实现：系统租户种平台三个角色，普通租户种租户三个角色，并同步固定权限集合。
/// 直接操作上下文而不走 RoleManager，避免 Identity 默认 RoleValidator 的全局角色名唯一校验与租户级重名冲突。
/// </summary>
public sealed class RolePresetSeeder : IRolePresetSeeder
{
    private readonly IdentityDbContext _dbContext;

    /// <summary>构造函数。</summary>
    public RolePresetSeeder(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    /// <inheritdoc />
    public async Task SeedAllAsync(CancellationToken cancellationToken = default)
    {
        var tenants = await _dbContext.Tenants.OrderBy(x => x.CreatedAt).ToListAsync(cancellationToken);
        foreach (var tenant in tenants)
            await SeedCoreAsync(tenant, cancellationToken);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task SeedAsync(Tenant tenant, CancellationToken cancellationToken = default)
    {
        await SeedCoreAsync(tenant, cancellationToken);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <summary>补齐单个租户的预置角色与权限（不单独保存，由调用方统一 SaveChanges）。</summary>
    private async Task SeedCoreAsync(Tenant tenant, CancellationToken cancellationToken)
    {
        var presets = tenant.IsMaster ? AdminPermissions.PlatformPresetRoles : AdminPermissions.TenantPresetRoles;
        var kind = tenant.IsMaster ? RoleKind.PlatformConsole : RoleKind.TenantConsole;

        var tenantRoles = await _dbContext.Roles
            .Where(x => x.TenantId == tenant.Id)
            .ToListAsync(cancellationToken);
        var roleIds = tenantRoles.Select(x => x.Id).ToList();
        var existingPermissions = roleIds.Count == 0
            ? new List<RolePermission>()
            : await _dbContext.RolePermissions.Where(x => roleIds.Contains(x.RoleId)).ToListAsync(cancellationToken);

        foreach (var preset in presets)
        {
            var normalized = preset.Name.ToUpperInvariant();
            var role = tenantRoles.FirstOrDefault(x => string.Equals(x.NormalizedName, normalized, StringComparison.Ordinal));
            if (role is null)
            {
                role = ApplicationRole.Create(tenant.Id, preset.Name, preset.DisplayName, kind, isSystem: true, preset.Description);
                _dbContext.Roles.Add(role);
                tenantRoles.Add(role);
            }
            else
            {
                // 系统预置角色类型、名称与描述固定，逐次校正避免历史脏数据残留。
                role.Kind = kind;
                role.IsSystem = true;
                role.Name = preset.Name;
                role.NormalizedName = normalized;
                role.UpdateProfile(preset.DisplayName, preset.Description);
            }

            var targetPermissions = AdminPermissions.GetPresetPermissions(preset.Name);
            var current = existingPermissions.Where(x => x.RoleId == role.Id).ToList();
            var toRemove = current.Where(x => !targetPermissions.Contains(x.Permission, StringComparer.Ordinal)).ToList();
            if (toRemove.Count > 0)
            {
                _dbContext.RolePermissions.RemoveRange(toRemove);
                existingPermissions.RemoveAll(x => toRemove.Contains(x));
            }

            foreach (var permission in targetPermissions)
            {
                if (current.Any(x => string.Equals(x.Permission, permission, StringComparison.Ordinal)))
                    continue;
                var entity = RolePermission.Create(role.Id, permission);
                _dbContext.RolePermissions.Add(entity);
                existingPermissions.Add(entity);
            }
        }
    }
}
