namespace abcsxl.identity.www.Models;

/// <summary>当前登录账号信息页视图模型（只读展示）。</summary>
public class AccountProfileViewModel
{
    /// <summary>用户名。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }

    /// <summary>邮箱。</summary>
    public string? Email { get; set; }

    /// <summary>手机号。</summary>
    public string? PhoneNumber { get; set; }

    /// <summary>所属租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;

    /// <summary>所属租户展示名称。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;

    /// <summary>角色列表。</summary>
    public IReadOnlyList<string> Roles { get; set; } = Array.Empty<string>();

    /// <summary>是否后台账号。</summary>
    public bool IsBackendAccount { get; set; }

    /// <summary>是否仍需修改密码。</summary>
    public bool MustChangePassword { get; set; }

    /// <summary>最近登录时间（UTC）。</summary>
    public DateTime? LastLoginAt { get; set; }

    /// <summary>提示消息。</summary>
    public string? Message { get; set; }
}
