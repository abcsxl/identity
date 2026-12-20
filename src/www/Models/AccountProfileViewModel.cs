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

    /// <summary>是否已启用多因素认证。</summary>
    public bool MfaEnabled { get; set; }

    /// <summary>是否已绑定认证器密钥。</summary>
    public bool MfaConfigured { get; set; }

    /// <summary>剩余恢复码数量。</summary>
    public int RecoveryCodesLeft { get; set; }

    /// <summary>一次性恢复码（换行分隔，只显示一次）。</summary>
    public string? RecoveryCodes { get; set; }

    /// <summary>MFA 操作提示。</summary>
    public string? MfaMessage { get; set; }

    /// <summary>当前有效会话。</summary>
    public IReadOnlyList<abcsxl.identity.Application.Auth.Sessions.UserSessionInfo> Sessions { get; set; }
        = Array.Empty<abcsxl.identity.Application.Auth.Sessions.UserSessionInfo>();

    /// <summary>提示消息。</summary>
    public string? Message { get; set; }
}
