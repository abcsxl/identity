using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Auth.Users;
using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.www.Models;

/// <summary>分页控件视图模型。</summary>
public class PaginationViewModel
{
    /// <summary>当前页码。</summary>
    public int Page { get; set; }
    /// <summary>每页条数。</summary>
    public int PageSize { get; set; }
    /// <summary>总条数。</summary>
    public int Total { get; set; }
    /// <summary>列表页 Action 名称。</summary>
    public string Action { get; set; } = string.Empty;
    /// <summary>保留的查询参数（不含 page/pageSize）。</summary>
    public Dictionary<string, string?> RouteValues { get; set; } = new();
    /// <summary>总页数。</summary>
    public int TotalPages => PageSize <= 0 ? 0 : (int)Math.Ceiling(Total / (double)PageSize);
}

/// <summary>租户新建/编辑表单模型。</summary>
public class AdminTenantFormViewModel
{
    /// <summary>是否编辑模式。</summary>
    public bool IsEdit { get; set; }
    /// <summary>租户主键（编辑时使用）。</summary>
    public Guid TenantId { get; set; }
    /// <summary>租户 Code（创建后不可改）。</summary>
    public string? Code { get; set; }
    /// <summary>展示名称。</summary>
    public string DisplayName { get; set; } = string.Empty;
    /// <summary>描述。</summary>
    public string? Description { get; set; }
    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; set; } = true;
}

/// <summary>用户新建表单模型。</summary>
public class AdminUserCreateViewModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>当前目标租户可见角色列表（具备角色管理权限时用于多选分配）。</summary>
    public IReadOnlyList<RoleInfo> AvailableRoles { get; set; } = Array.Empty<RoleInfo>();
    /// <summary>是否具备角色管理权限。</summary>
    public bool CanManageRoles { get; set; }
}

/// <summary>用户编辑表单模型。</summary>
public class AdminUserEditViewModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>待编辑用户。</summary>
    public TenantUserInfo? User { get; set; }
    /// <summary>当前目标租户可见角色列表（具备角色管理权限时用于多选分配）。</summary>
    public IReadOnlyList<RoleInfo> AvailableRoles { get; set; } = Array.Empty<RoleInfo>();
    /// <summary>是否具备角色管理权限。</summary>
    public bool CanManageRoles { get; set; }
    /// <summary>是否具备用户管理权限（无权限时编辑页只读展示）。</summary>
    public bool CanManageUsers { get; set; }
}

/// <summary>客户端新建/编辑表单模型。</summary>
public class AdminClientFormViewModel
{
    /// <summary>是否编辑模式。</summary>
    public bool IsEdit { get; set; }
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>编辑时的客户端信息。</summary>
    public TenantClientInfo? Client { get; set; }
}

/// <summary>Scope 新建/编辑表单模型。</summary>
public class AdminScopeFormViewModel
{
    /// <summary>是否编辑模式。</summary>
    public bool IsEdit { get; set; }
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>编辑时的 Scope 信息。</summary>
    public TenantScopeInfo? Scope { get; set; }
}
