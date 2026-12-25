using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Roles;

/// <summary>
/// 角色公开信息（含控制台权限列表与已分配用户数）。
/// </summary>
public sealed class RoleInfo
{
    /// <summary>角色主键。</summary>
    public Guid Id { get; init; }
    /// <summary>角色名称（租户内唯一，带 platform_ 或 tenant_ 前缀）。</summary>
    public string Name { get; init; } = string.Empty;
    /// <summary>展示名称。</summary>
    public string DisplayName { get; init; } = string.Empty;
    /// <summary>角色描述。</summary>
    public string? Description { get; init; }
    /// <summary>角色类型。</summary>
    public RoleKind Kind { get; init; }
    /// <summary>是否系统预置角色。</summary>
    public bool IsSystem { get; init; }
    /// <summary>是否业务角色（仅在开启授权决策后写入令牌）。</summary>
    public bool IsBusiness => Kind == RoleKind.TenantBusiness;
    /// <summary>控制台权限编码列表（业务角色为空）。</summary>
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    /// <summary>已分配用户数。</summary>
    public int UserCount { get; init; }
    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; init; }
}

/// <summary>
/// 创建角色请求。
/// </summary>
public sealed class RoleCreateRequest
{
    /// <summary>角色名称（自动归一化为小写并补全对应前缀）。</summary>
    public string? Name { get; set; }
    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }
    /// <summary>描述。</summary>
    public string? Description { get; set; }
    /// <summary>控制台权限编码列表（仅控制台角色有效，业务角色忽略）。</summary>
    public IReadOnlyList<string>? Permissions { get; set; }
}

/// <summary>
/// 更新角色请求（名称与类型不可变更）。
/// </summary>
public sealed class RoleUpdateRequest
{
    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }
    /// <summary>描述。</summary>
    public string? Description { get; set; }
    /// <summary>控制台权限编码列表（仅非系统控制台角色有效）。</summary>
    public IReadOnlyList<string>? Permissions { get; set; }
}

/// <summary>
/// 租户角色管理服务：角色列表、创建、更新、删除及令牌业务角色解析。
/// </summary>
public interface IRoleManagementService
{
    /// <summary>查询租户可见角色列表（普通租户关闭授权决策时隐藏业务角色）。</summary>
    Task<IReadOnlyList<RoleInfo>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>按主键查询租户内可见角色，不存在或不可见返回 null。</summary>
    Task<RoleInfo?> GetAsync(Guid tenantId, Guid roleId, CancellationToken cancellationToken = default);

    /// <summary>在租户内创建角色（自动补全 platform_/tenant_ 前缀并校验边界）。</summary>
    Task<RoleInfo> CreateAsync(Guid tenantId, RoleCreateRequest request, CancellationToken cancellationToken = default);

    /// <summary>更新租户内非系统控制台角色的展示信息与权限。</summary>
    Task<RoleInfo> UpdateAsync(Guid tenantId, Guid roleId, RoleUpdateRequest request, CancellationToken cancellationToken = default);

    /// <summary>删除租户内非系统角色并解除其用户关联。</summary>
    Task DeleteAsync(Guid tenantId, Guid roleId, CancellationToken cancellationToken = default);

    /// <summary>查询租户是否开启授权决策（authorization.rbacEnabled）。</summary>
    Task<bool> IsRbacEnabledAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>查询用户应写入访问令牌的业务角色名（仅非主租户开启授权决策后的 tenant_ 前缀业务角色）。</summary>
    Task<IReadOnlyList<string>> GetTokenRolesAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);
}

/// <summary>
/// 预置角色与权限初始化服务（幂等，租户创建及启动时调用）。
/// </summary>
public interface IRolePresetSeeder
{
    /// <summary>为指定租户补齐预置角色与固定权限。</summary>
    Task SeedAsync(Tenant tenant, CancellationToken cancellationToken = default);

    /// <summary>为全部既存租户补齐预置角色与固定权限。</summary>
    Task SeedAllAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// 管理面授权解析结果状态。
/// </summary>
public enum AdminAuthorizationStatus
{
    /// <summary>已授权。</summary>
    Ok = 0,
    /// <summary>未认证或账号不可用。</summary>
    Unauthorized = 1,
    /// <summary>无管理台权限或越权访问其他租户。</summary>
    Forbidden = 2,
    /// <summary>目标租户不存在。</summary>
    TenantNotFound = 3
}

/// <summary>
/// 管理面授权解析结果：当前账号、目标租户、可见租户与权限集合。
/// </summary>
public sealed class AdminAuthorizationResult
{
    /// <summary>解析状态。</summary>
    public AdminAuthorizationStatus Status { get; init; }
    /// <summary>当前登录用户。</summary>
    public ApplicationUser? User { get; init; }
    /// <summary>当前用户所属租户。</summary>
    public Tenant? OwnTenant { get; init; }
    /// <summary>本次操作目标租户。</summary>
    public Tenant? TargetTenant { get; init; }
    /// <summary>当前用户是否运行在系统租户（平台控制台）。</summary>
    public bool IsPlatform { get; init; }
    /// <summary>当前用户可见租户列表（平台为全部，租户仅本租户）。</summary>
    public IReadOnlyList<Tenant> VisibleTenants { get; init; } = Array.Empty<Tenant>();
    /// <summary>当前用户在本租户控制台角色中拥有的权限集合。</summary>
    public IReadOnlySet<string> Permissions { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>是否解析成功。</summary>
    public bool IsOk => Status == AdminAuthorizationStatus.Ok;
}

/// <summary>
/// 管理台授权服务：根据当前账号在本租户控制台角色解析权限，并按平台/租户边界解析目标租户。
/// </summary>
public interface IAdminAuthorizationService
{
    /// <summary>
    /// 解析当前账号的管理台权限与目标租户。
    /// pathTenantId 为路由中的租户，requestedTenantId 为查询/表单传入的租户；普通租户跨租户访问一律拒绝。
    /// </summary>
    Task<AdminAuthorizationResult> ResolveAsync(Guid userId, Guid? pathTenantId, Guid? requestedTenantId, CancellationToken cancellationToken = default);
}
