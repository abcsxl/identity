using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Auth.Users;
using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.www.Models;

/// <summary>租户 Scope 管理页模型。</summary>
public class AdminScopesViewModel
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
    /// <summary>Scope 列表。</summary>
    public IReadOnlyList<TenantScopeInfo> Scopes { get; set; } = Array.Empty<TenantScopeInfo>();
    /// <summary>搜索关键字。</summary>
    public string? Keyword { get; set; }
    /// <summary>当前页码。</summary>
    public int Page { get; set; } = 1;
    /// <summary>每页条数。</summary>
    public int PageSize { get; set; } = 20;
    /// <summary>总条数。</summary>
    public int Total { get; set; }
    /// <summary>提示信息。</summary>
    public string? Message { get; set; }
}

/// <summary>租户客户端管理页模型。</summary>
public class AdminClientsViewModel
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
    /// <summary>客户端列表。</summary>
    public IReadOnlyList<TenantClientInfo> Clients { get; set; } = Array.Empty<TenantClientInfo>();
    /// <summary>搜索关键字。</summary>
    public string? Keyword { get; set; }
    /// <summary>当前页码。</summary>
    public int Page { get; set; } = 1;
    /// <summary>每页条数。</summary>
    public int PageSize { get; set; } = 20;
    /// <summary>总条数。</summary>
    public int Total { get; set; }
    /// <summary>提示信息。</summary>
    public string? Message { get; set; }
}

/// <summary>租户用户管理页模型。</summary>
public class AdminUsersViewModel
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
    /// <summary>用户列表。</summary>
    public IReadOnlyList<TenantUserInfo> Users { get; set; } = Array.Empty<TenantUserInfo>();
    /// <summary>搜索关键字。</summary>
    public string? Keyword { get; set; }
    /// <summary>当前页码。</summary>
    public int Page { get; set; } = 1;
    /// <summary>每页条数。</summary>
    public int PageSize { get; set; } = 20;
    /// <summary>总条数。</summary>
    public int Total { get; set; }
    /// <summary>提示信息。</summary>
    public string? Message { get; set; }
    /// <summary>当前登录用户是否具备用户管理权限（无权限时隐藏写操作入口）。</summary>
    public bool CanManageUsers { get; set; }
}
