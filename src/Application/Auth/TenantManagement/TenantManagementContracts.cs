using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.Application.Auth.TenantManagement;

/// <summary>
/// 创建租户请求：同时创建该租户的初始租户管理员（平台管理员操作）。
/// </summary>
public sealed class TenantCreateRequest
{
    /// <summary>租户标识（Code），全局唯一。</summary>
    public string? Code { get; set; }
    /// <summary>租户展示名称。</summary>
    public string? DisplayName { get; set; }
    /// <summary>租户描述。</summary>
    public string? Description { get; set; }
    /// <summary>初始租户管理员用户名。</summary>
    public string? AdminUserName { get; set; }
    /// <summary>初始租户管理员密码。</summary>
    public string? AdminPassword { get; set; }
    /// <summary>初始租户管理员展示名称。</summary>
    public string? AdminDisplayName { get; set; }
    /// <summary>初始租户管理员邮箱。</summary>
    public string? AdminEmail { get; set; }
    /// <summary>初始租户管理员手机号，可选。</summary>
    public string? AdminPhoneNumber { get; set; }
    /// <summary>初始管理员是否首次登录强制改密，默认 true。</summary>
    public bool MustChangePassword { get; set; } = true;
}

/// <summary>
/// 创建租户结果。
/// </summary>
public sealed class TenantCreateResult
{
    /// <summary>新建租户。</summary>
    public Tenant Tenant { get; init; } = null!;
    /// <summary>初始租户管理员用户主键。</summary>
    public Guid AdminUserId { get; init; }
    /// <summary>初始租户管理员用户名。</summary>
    public string AdminUserName { get; init; } = string.Empty;
}

/// <summary>
/// 租户管理服务：平台管理员创建/更新/启停租户。
/// </summary>
public interface ITenantManagementService
{
    /// <summary>创建租户并同步创建初始租户管理员（tenant_admin，后台账号）；失败时回滚。</summary>
    Task<TenantCreateResult> CreateWithAdminAsync(TenantCreateRequest request, CancellationToken cancellationToken = default);

    /// <summary>更新租户展示信息与启停状态。</summary>
    Task<Tenant> UpdateAsync(Guid tenantId, string displayName, string? description, bool isEnabled, CancellationToken cancellationToken = default);
}
