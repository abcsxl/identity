using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.www.Models;

/// <summary>租户角色管理列表页模型。</summary>
public class AdminRolesViewModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员（系统租户控制台）。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>目标租户是否为主租户（系统租户）。</summary>
    public bool IsMasterTenant { get; set; }
    /// <summary>目标租户是否已启用授权决策（RBAC）。</summary>
    public bool RbacEnabled { get; set; }
    /// <summary>是否具备角色管理权限。</summary>
    public bool CanManageRoles { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>角色列表。</summary>
    public IReadOnlyList<RoleInfo> Roles { get; set; } = Array.Empty<RoleInfo>();
    /// <summary>提示信息。</summary>
    public string? Message { get; set; }
}

/// <summary>角色新建/编辑表单页模型。</summary>
public class AdminRoleFormViewModel
{
    /// <summary>是否编辑模式。</summary>
    public bool IsEdit { get; set; }
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员（系统租户控制台）。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>目标租户是否为主租户（系统租户）。</summary>
    public bool IsMasterTenant { get; set; }
    /// <summary>待编辑角色（新建时为空）。</summary>
    public RoleInfo? Role { get; set; }
    /// <summary>按分组展示的可分配控制台权限目录。</summary>
    public IReadOnlyList<RolePermissionGroup> PermissionGroups { get; set; } = Array.Empty<RolePermissionGroup>();
    /// <summary>可选择的角色名称前缀提示。</summary>
    public string PrefixHint { get; set; } = string.Empty;
    /// <summary>当前登录用户是否拥有角色管理权限（仅查看权限时表单只读）。</summary>
    public bool CanManage { get; set; }
}

/// <summary>按分组聚合的权限目录项。</summary>
public class RolePermissionGroup
{
    /// <summary>权限分组名称。</summary>
    public string Group { get; set; } = string.Empty;
    /// <summary>组内权限列表。</summary>
    public IReadOnlyList<AdminPermissions.PermissionDefinition> Permissions { get; set; } = Array.Empty<AdminPermissions.PermissionDefinition>();
}
