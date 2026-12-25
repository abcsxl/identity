using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 管理台授权服务实现：按「账号所属租户 + 本租户控制台角色权限」判定管理台访问，
/// 取代按角色名判定的旧逻辑；普通租户严禁跨租户访问，系统租户即平台控制台。
/// </summary>
public sealed class AdminAuthorizationService : IAdminAuthorizationService
{
    private readonly IdentityDbContext _dbContext;

    /// <summary>构造函数。</summary>
    public AdminAuthorizationService(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    /// <inheritdoc />
    public async Task<AdminAuthorizationResult> ResolveAsync(Guid userId, Guid? pathTenantId, Guid? requestedTenantId, CancellationToken cancellationToken = default)
    {
        if (userId == Guid.Empty)
            return new AdminAuthorizationResult { Status = AdminAuthorizationStatus.Unauthorized };

        var user = await _dbContext.Users.AsNoTracking().FirstOrDefaultAsync(x => x.Id == userId, cancellationToken);
        if (user is null || !IsUsable(user))
            return new AdminAuthorizationResult { Status = AdminAuthorizationStatus.Unauthorized };

        var tenants = await _dbContext.Tenants.AsNoTracking().OrderBy(x => x.CreatedAt).ToListAsync(cancellationToken);
        var ownTenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
        if (ownTenant is null || !ownTenant.IsEnabled)
            return new AdminAuthorizationResult { Status = AdminAuthorizationStatus.Unauthorized, User = user };

        // 控制台访问只由本租户控制台角色决定：系统租户看平台控制台角色，普通租户看租户控制台角色；业务角色不参与管理台判定。
        var consoleKind = ownTenant.IsMaster ? RoleKind.PlatformConsole : RoleKind.TenantConsole;
        var roleIds = await (
            from userRole in _dbContext.UserRoles
            join role in _dbContext.Roles on userRole.RoleId equals role.Id
            where userRole.UserId == userId && role.TenantId == ownTenant.Id && role.Kind == consoleKind
            select role.Id).ToListAsync(cancellationToken);
        if (roleIds.Count == 0)
            return new AdminAuthorizationResult { Status = AdminAuthorizationStatus.Forbidden, User = user, OwnTenant = ownTenant, IsPlatform = ownTenant.IsMaster };

        var permissionList = await _dbContext.RolePermissions
            .AsNoTracking()
            .Where(x => roleIds.Contains(x.RoleId))
            .Select(x => x.Permission)
            .Distinct()
            .ToListAsync(cancellationToken);
        var permissions = new HashSet<string>(permissionList, StringComparer.Ordinal);

        Tenant? targetTenant;
        IReadOnlyList<Tenant> visibleTenants;
        if (ownTenant.IsMaster)
        {
            // 平台控制台可切换到任意租户，但路径租户与请求租户不得互相矛盾。
            if (pathTenantId.HasValue && requestedTenantId.HasValue && pathTenantId.Value != requestedTenantId.Value)
                return Forbidden(user, ownTenant, permissions, true);
            var explicitTenantId = requestedTenantId ?? pathTenantId;
            if (explicitTenantId.HasValue)
            {
                targetTenant = tenants.FirstOrDefault(x => x.Id == explicitTenantId.Value);
                if (targetTenant is null)
                    return new AdminAuthorizationResult
                    {
                        Status = AdminAuthorizationStatus.TenantNotFound,
                        User = user,
                        OwnTenant = ownTenant,
                        IsPlatform = true,
                        VisibleTenants = tenants,
                        Permissions = permissions
                    };
            }
            else
            {
                targetTenant = ownTenant;
            }

            visibleTenants = tenants;
        }
        else
        {
            // 普通租户仅能访问自身租户；路由或请求指向其他租户一律拒绝。
            if ((pathTenantId.HasValue && pathTenantId.Value != ownTenant.Id) ||
                (requestedTenantId.HasValue && requestedTenantId.Value != ownTenant.Id))
                return Forbidden(user, ownTenant, permissions, false);
            targetTenant = ownTenant;
            visibleTenants = new[] { ownTenant };
        }

        return new AdminAuthorizationResult
        {
            Status = AdminAuthorizationStatus.Ok,
            User = user,
            OwnTenant = ownTenant,
            TargetTenant = targetTenant,
            IsPlatform = ownTenant.IsMaster,
            VisibleTenants = visibleTenants,
            Permissions = permissions
        };
    }

    /// <summary>判断账号当前是否可用（启用、未合并、未软删除）。</summary>
    private static bool IsUsable(ApplicationUser user) => user.IsEnabled && !user.IsMerged && user.DeletedAt is null;

    /// <summary>构造越权结果。</summary>
    private static AdminAuthorizationResult Forbidden(ApplicationUser user, Tenant ownTenant, IReadOnlySet<string> permissions, bool isPlatform) => new()
    {
        Status = AdminAuthorizationStatus.Forbidden,
        User = user,
        OwnTenant = ownTenant,
        IsPlatform = isPlatform,
        Permissions = permissions
    };
}
