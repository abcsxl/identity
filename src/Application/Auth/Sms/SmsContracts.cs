namespace abcsxl.identity.Application.Auth.Sms;

/// <summary>
/// 短信发送场景类型。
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
    ChangeNew = 4
}

/// <summary>
/// 短信发送抽象：生产通道与开发固定码实现均实现此接口。
/// </summary>
public interface ISmsSender
{
    /// <summary>发送验证码短信。</summary>
    Task SendAsync(string phoneNumber, string code, SmsPurpose purpose, CancellationToken cancellationToken = default);
}

/// <summary>
/// 短信配置项（部署级配置，不随租户配置保存）。
/// </summary>
public sealed class SmsOptions
{
    /// <summary>配置节名称。</summary>
    public const string SectionName = "Sms";

    /// <summary>开发模式：不真实发送，接受固定验证码。</summary>
    public bool DevMode { get; set; }

    /// <summary>开发模式固定验证码。</summary>
    public string DevFixedCode { get; set; } = "123456";
}
