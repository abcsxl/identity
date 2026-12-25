using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Sms;

/// <summary>
/// 短信发送抽象：生产通道与开发固定码实现均实现此接口。
/// </summary>
public interface ISmsSender
{
    /// <summary>发送验证码短信。</summary>
    Task SendAsync(Guid tenantId, string phoneNumber, string code, SmsPurpose purpose, CancellationToken cancellationToken = default);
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

    /// <summary>同号同用途发送间隔秒数（默认 60 秒）。</summary>
    public int SendIntervalSeconds { get; set; } = 60;

    /// <summary>同一手机号每日发送上限（UTC 日界，默认 5 次）。</summary>
    public int DailyLimit { get; set; } = 5;

    /// <summary>验证码有效期秒数（默认 300 秒）。</summary>
    public int CodeExpirySeconds { get; set; } = 300;

    /// <summary>单条验证码最大尝试次数（默认 5 次）。</summary>
    public int MaxAttempts { get; set; } = 5;
}
