namespace abcsxl.identity.Domain.Enums;

/// <summary>
/// 短信验证码用途。
/// </summary>
public enum SmsPurpose
{
    /// <summary>登录验证码。</summary>
    Login = 1,

    /// <summary>绑定手机号验证码。</summary>
    Bind = 2,

    /// <summary>换绑旧号验证码。</summary>
    ChangeOld = 3,

    /// <summary>换绑新号验证码。</summary>
    ChangeNew = 4,

    /// <summary>重置/修改密码验证码。</summary>
    ResetPassword = 5
}
