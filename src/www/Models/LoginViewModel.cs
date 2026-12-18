namespace abcsxl.identity.www.Models;

/// <summary>
/// 登录页视图模型。
/// </summary>
public class LoginViewModel
{
    /// <summary>租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>租户 Code。</summary>
    public string Code { get; set; } = string.Empty;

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

    /// <summary>当前租户品牌信息。</summary>
    public abcsxl.identity.www.Services.TenantBrandingViewModel Branding { get; set; }
        = abcsxl.identity.www.Services.TenantBrandingViewModel.Default();
}

/// <summary>
/// 强制/主动修改密码页视图模型。
/// </summary>
public class ChangePasswordViewModel
{
    /// <summary>当前密码。</summary>
    public string CurrentPassword { get; set; } = string.Empty;

    /// <summary>新密码。</summary>
    public string NewPassword { get; set; } = string.Empty;

    /// <summary>确认新密码。</summary>
    public string ConfirmPassword { get; set; } = string.Empty;

    /// <summary>改密成功后的回跳地址。</summary>
    public string? ReturnUrl { get; set; }

    /// <summary>错误提示。</summary>
    public string? ErrorMessage { get; set; }

    /// <summary>是否因首次登录强制改密进入。</summary>
    public bool IsRequired { get; set; }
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

    /// <summary>当前所属租户 Code。</summary>
    public string Code { get; set; } = string.Empty;

    /// <summary>租户列表。</summary>
    public IReadOnlyList<abcsxl.identity.Domain.Entities.Tenant> Tenants { get; set; } = Array.Empty<abcsxl.identity.Domain.Entities.Tenant>();
}
