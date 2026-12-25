using System.Text.RegularExpressions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户角色管理服务实现：平台前缀与租户前缀边界、系统预置角色保护、租户内唯一与授权决策开关联动。
/// 所有角色写入直接操作 DbContext，避免 Identity 默认按全局角色名查找/校验带来的跨租户串角色风险。
/// </summary>
public sealed class RoleManagementService : IRoleManagementService
{
    private static readonly Regex RoleNamePattern = new("^[a-z0-9_]{2,60}$", RegexOptions.Compiled);
    private readonly IdentityDbContext _dbContext;
    private readonly ITenantSettingsService _settingsService;

    /// <summary>构造函数。</summary>
    public RoleManagementService(IdentityDbContext dbContext, ITenantSettingsService settingsService)
    {
        _dbContext = dbContext;
        _settingsService = settingsService;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<RoleInfo>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.AsNoTracking().FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken);
        if (tenant is null)
            throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);

        var rbacEnabled = tenant.IsMaster || await IsRbacEnabledAsync(tenantId, cancellationToken);
        var query = _dbContext.Roles.AsNoTracking().Where(x => x.TenantId == tenantId);
        if (!rbacEnabled)
            query = query.Where(x => x.Kind != RoleKind.TenantBusiness);

        var roles = await query
            .OrderBy(x => x.IsSystem ? 0 : 1)
            .ThenBy(x => x.Kind == RoleKind.TenantBusiness ? 1 : 0)
            .ThenBy(x => x.Name)
            .ToListAsync(cancellationToken);
        var roleIds = roles.Select(x => x.Id).ToList();
        var permissions = roleIds.Count == 0
            ? new List<RolePermission>()
            : await _dbContext.RolePermissions.AsNoTracking().Where(x => roleIds.Contains(x.RoleId)).ToListAsync(cancellationToken);
        var counts = roleIds.Count == 0
            ? new Dictionary<Guid, int>()
            : await _dbContext.UserRoles.AsNoTracking()
                .Where(x => roleIds.Contains(x.RoleId))
                .GroupBy(x => x.RoleId)
                .Select(g => new { RoleId = g.Key, Count = g.Count() })
                .ToDictionaryAsync(x => x.RoleId, x => x.Count, cancellationToken);

        return roles.Select(x => ToInfo(
            x,
            permissions.Where(p => p.RoleId == x.Id).Select(p => p.Permission).OrderBy(p => p, StringComparer.Ordinal).ToList(),
            counts.GetValueOrDefault(x.Id))).ToList();
    }

    /// <inheritdoc />
    public async Task<RoleInfo?> GetAsync(Guid tenantId, Guid roleId, CancellationToken cancellationToken = default)
    {
        var role = await _dbContext.Roles.AsNoTracking().FirstOrDefaultAsync(x => x.Id == roleId && x.TenantId == tenantId, cancellationToken);
        if (role is null)
            return null;
        if (role.Kind == RoleKind.TenantBusiness && !await IsRbacEnabledAsync(tenantId, cancellationToken))
            return null;

        var permissions = await _dbContext.RolePermissions.AsNoTracking()
            .Where(x => x.RoleId == role.Id)
            .Select(x => x.Permission)
            .OrderBy(x => x)
            .ToListAsync(cancellationToken);
        var userCount = await _dbContext.UserRoles.AsNoTracking().CountAsync(x => x.RoleId == role.Id, cancellationToken);
        return ToInfo(role, permissions, userCount);
    }

    /// <inheritdoc />
    public async Task<RoleInfo> CreateAsync(Guid tenantId, RoleCreateRequest request, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.AsNoTracking().FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken);
        if (tenant is null)
            throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);

        var rawName = NormalizeRawName(request.Name);
        if (rawName.StartsWith(AdminPermissions.PlatformPrefix, StringComparison.Ordinal) && !tenant.IsMaster)
            throw new AuthOperationException("ROLE_PREFIX_FORBIDDEN", "普通租户不允许创建 platform_ 前缀的角色。", 400);

        RoleKind kind;
        if (tenant.IsMaster)
        {
            kind = RoleKind.PlatformConsole;
            if (!rawName.StartsWith(AdminPermissions.PlatformPrefix, StringComparison.Ordinal))
                rawName = AdminPermissions.PlatformPrefix + rawName;
        }
        else
        {
            if (!await IsRbacEnabledAsync(tenantId, cancellationToken))
                throw new AuthOperationException("RBAC_DISABLED", "当前租户未启用授权决策（RBAC），无法创建业务角色。", 409);
            kind = RoleKind.TenantBusiness;
            if (!rawName.StartsWith(AdminPermissions.TenantPrefix, StringComparison.Ordinal))
                rawName = AdminPermissions.TenantPrefix + rawName;
        }

        ValidateName(rawName);
        var normalized = rawName.ToUpperInvariant();
        var exists = await _dbContext.Roles.AnyAsync(x => x.TenantId == tenantId && x.NormalizedName == normalized, cancellationToken);
        if (exists)
            throw new AuthOperationException("ROLE_NAME_EXISTS", "该租户内已存在同名角色。", 409);

        var displayName = NormalizeDisplayName(request.DisplayName, rawName);
        var description = NormalizeDescription(request.Description);
        var permissions = kind == RoleKind.TenantBusiness
            ? new List<string>()
            : NormalizePermissions(request.Permissions);

        var role = ApplicationRole.Create(tenantId, rawName, displayName, kind, isSystem: false, description);
        _dbContext.Roles.Add(role);
        foreach (var permission in permissions)
            _dbContext.RolePermissions.Add(RolePermission.Create(role.Id, permission));
        try
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            throw new AuthOperationException("ROLE_NAME_EXISTS", "该租户内已存在同名角色。", 409);
        }

        return ToInfo(role, permissions, 0);
    }

    /// <inheritdoc />
    public async Task<RoleInfo> UpdateAsync(Guid tenantId, Guid roleId, RoleUpdateRequest request, CancellationToken cancellationToken = default)
    {
        var role = await _dbContext.Roles.FirstOrDefaultAsync(x => x.Id == roleId && x.TenantId == tenantId, cancellationToken);
        if (role is null)
            throw new AuthOperationException("ROLE_NOT_FOUND", "角色不存在。", 404);
        if (role.Kind == RoleKind.TenantBusiness && !await IsRbacEnabledAsync(tenantId, cancellationToken))
            throw new AuthOperationException("ROLE_NOT_FOUND", "角色不存在或未启用授权决策。", 404);
        if (role.IsSystem)
            throw new AuthOperationException("ROLE_SYSTEM_IMMUTABLE", "系统预置角色不可修改。", 409);

        role.UpdateProfile(NormalizeDisplayName(request.DisplayName, role.Name ?? role.DisplayName), NormalizeDescription(request.Description));

        List<string> permissions;
        if (role.Kind == RoleKind.TenantBusiness)
        {
            permissions = new List<string>();
            // 业务角色不允许挂载控制台权限；若历史数据残留则一并清理。
            var stalePermissions = await _dbContext.RolePermissions.Where(x => x.RoleId == role.Id).ToListAsync(cancellationToken);
            if (stalePermissions.Count > 0)
                _dbContext.RolePermissions.RemoveRange(stalePermissions);
        }
        else
        {
            permissions = NormalizePermissions(request.Permissions);
            var current = await _dbContext.RolePermissions.Where(x => x.RoleId == role.Id).ToListAsync(cancellationToken);
            // 增量替换权限：只删移除项、只增新增项，避免保留权限在同一事务内删后重建触发 (RoleId, Permission) 唯一索引冲突。
            var toRemove = current.Where(x => !permissions.Contains(x.Permission, StringComparer.Ordinal)).ToList();
            if (toRemove.Count > 0)
                _dbContext.RolePermissions.RemoveRange(toRemove);
            foreach (var permission in permissions)
            {
                if (current.Any(x => string.Equals(x.Permission, permission, StringComparison.Ordinal)))
                    continue;
                _dbContext.RolePermissions.Add(RolePermission.Create(role.Id, permission));
            }
        }

        await _dbContext.SaveChangesAsync(cancellationToken);
        var userCount = await _dbContext.UserRoles.AsNoTracking().CountAsync(x => x.RoleId == role.Id, cancellationToken);
        return ToInfo(role, permissions, userCount);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid tenantId, Guid roleId, CancellationToken cancellationToken = default)
    {
        var role = await _dbContext.Roles.FirstOrDefaultAsync(x => x.Id == roleId && x.TenantId == tenantId, cancellationToken);
        if (role is null)
            throw new AuthOperationException("ROLE_NOT_FOUND", "角色不存在。", 404);
        if (role.Kind == RoleKind.TenantBusiness && !await IsRbacEnabledAsync(tenantId, cancellationToken))
            throw new AuthOperationException("ROLE_NOT_FOUND", "角色不存在或未启用授权决策。", 404);
        if (role.IsSystem)
            throw new AuthOperationException("ROLE_SYSTEM_IMMUTABLE", "系统预置角色不可删除。", 409);

        var userRoles = await _dbContext.UserRoles.Where(x => x.RoleId == role.Id).ToListAsync(cancellationToken);
        _dbContext.UserRoles.RemoveRange(userRoles);
        var permissions = await _dbContext.RolePermissions.Where(x => x.RoleId == role.Id).ToListAsync(cancellationToken);
        _dbContext.RolePermissions.RemoveRange(permissions);
        var claims = await _dbContext.RoleClaims.Where(x => x.RoleId == role.Id).ToListAsync(cancellationToken);
        _dbContext.RoleClaims.RemoveRange(claims);
        _dbContext.Roles.Remove(role);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task<bool> IsRbacEnabledAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var values = await _settingsService.GetNamespaceAsync(tenantId, TenantSettingCatalog.AuthorizationNamespace, cancellationToken);
        return values.TryGetValue(TenantSettingCatalog.RbacEnabledKey, out var raw) &&
               bool.TryParse(raw, out var enabled) && enabled;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> GetTokenRolesAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.AsNoTracking().FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken);
        if (tenant is null || tenant.IsMaster)
            return Array.Empty<string>();
        if (!await IsRbacEnabledAsync(tenantId, cancellationToken))
            return Array.Empty<string>();

        // 只下发本租户 tenant_ 前缀的业务角色；控制台角色永不进入令牌。
        var roles = await (
            from userRole in _dbContext.UserRoles
            join role in _dbContext.Roles on userRole.RoleId equals role.Id
            where userRole.UserId == userId &&
                  role.TenantId == tenantId &&
                  role.Kind == RoleKind.TenantBusiness &&
                  role.Name != null && role.Name.StartsWith(AdminPermissions.TenantPrefix)
            select role.Name!).ToListAsync(cancellationToken);
        return roles.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList();
    }

    /// <summary>映射角色实体为公开信息。</summary>
    private static RoleInfo ToInfo(ApplicationRole role, IReadOnlyList<string> permissions, int userCount) => new()
    {
        Id = role.Id,
        Name = role.Name ?? string.Empty,
        DisplayName = role.DisplayName,
        Description = role.Description,
        Kind = role.Kind,
        IsSystem = role.IsSystem,
        Permissions = permissions,
        UserCount = userCount,
        CreatedAt = role.CreatedAt
    };

    /// <summary>归一化原始角色名（去空白、转小写）；为空抛业务异常。</summary>
    private static string NormalizeRawName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new AuthOperationException("ROLE_NAME_REQUIRED", "角色名称不能为空。", 400);
        return name.Trim().ToLowerInvariant();
    }

    /// <summary>校验角色名格式（小写字母、数字、下划线，长度 2-60）。</summary>
    private static void ValidateName(string name)
    {
        if (!RoleNamePattern.IsMatch(name))
            throw new AuthOperationException("ROLE_NAME_INVALID", "角色名称只能包含小写字母、数字与下划线，长度 2-60。", 400);
    }

    /// <summary>归一化展示名称；为空时回退角色名，长度上限 200。</summary>
    private static string NormalizeDisplayName(string? displayName, string fallback)
    {
        var value = string.IsNullOrWhiteSpace(displayName) ? fallback : displayName.Trim();
        if (value.Length > 200)
            throw new AuthOperationException("ROLE_DISPLAY_NAME_TOO_LONG", "角色显示名称不能超过 200 个字符。", 400);
        return value;
    }

    /// <summary>归一化描述；长度上限 500。</summary>
    private static string? NormalizeDescription(string? description)
    {
        if (string.IsNullOrWhiteSpace(description))
            return null;
        var value = description.Trim();
        if (value.Length > 500)
            throw new AuthOperationException("ROLE_DESCRIPTION_TOO_LONG", "角色描述不能超过 500 个字符。", 400);
        return value;
    }

    /// <summary>校验并去重权限编码列表，拒绝目录之外的权限。</summary>
    private static List<string> NormalizePermissions(IReadOnlyList<string>? permissions)
    {
        if (permissions is null || permissions.Count == 0)
            return new List<string>();
        var result = new List<string>();
        foreach (var raw in permissions)
        {
            var code = (raw ?? string.Empty).Trim();
            if (code.Length == 0)
                continue;
            if (!AdminPermissions.IsConsolePermission(code))
                throw new AuthOperationException("ROLE_PERMISSION_INVALID", $"未知的控制台权限：{code}。", 400);
            if (!result.Contains(code, StringComparer.Ordinal))
                result.Add(code);
        }
        return result;
    }
}
