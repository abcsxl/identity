namespace com.abcsxl.identity.www.Models;

/// <summary>
/// 登录页视图模型。
/// </summary>
public class LoginViewModel
{
    /// <summary>租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>租户 Realm。</summary>
    public string Realm { get; set; } = string.Empty;

    /// <summary>租户展示名称。</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>用户名。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>密码。</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>是否记住登录。</summary>
    public bool RememberMe { get; set; }

    /// <summary>登录成功后回跳地址。</summary>
    public string? ReturnUrl { get; set; }

    /// <summary>错误提示。</summary>
    public string? ErrorMessage { get; set; }
}

/// <summary>
/// 管理后台首页视图模型。
/// </summary>
public class AdminIndexViewModel
{
    /// <summary>当前登录用户名。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>当前登录用户展示名。</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>当前所属租户 Realm。</summary>
    public string Realm { get; set; } = string.Empty;

    /// <summary>租户列表。</summary>
    public IReadOnlyList<com.abcsxl.identity.Domain.Entities.Tenant> Tenants { get; set; } = Array.Empty<com.abcsxl.identity.Domain.Entities.Tenant>();
}
