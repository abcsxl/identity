namespace abcsxl.identity.www.Models;

/// <summary>二次验证页视图模型。</summary>
public class TwoFactorViewModel
{
    /// <summary>认证器验证码或恢复码。</summary>
    public string? Code { get; set; }

    /// <summary>是否记住登录。</summary>
    public bool RememberMe { get; set; }

    /// <summary>登录成功后的回跳地址。</summary>
    public string? ReturnUrl { get; set; }

    /// <summary>错误提示。</summary>
    public string? ErrorMessage { get; set; }
}

/// <summary>认证器绑定页视图模型。</summary>
public class MfaSetupViewModel
{
    /// <summary>认证器密钥。</summary>
    public string Secret { get; set; } = string.Empty;

    /// <summary>otpauth URI。</summary>
    public string OtpauthUri { get; set; } = string.Empty;

    /// <summary>提示消息。</summary>
    public string? Message { get; set; }
}
