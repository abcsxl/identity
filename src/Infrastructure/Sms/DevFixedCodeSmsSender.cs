using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Domain.Enums;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace abcsxl.identity.Infrastructure.Sms;

/// <summary>
/// 开发模式短信发送实现：不真实发送短信，只记录脱敏日志，固定验证码由 SmsOptions 控制。
/// </summary>
public sealed class DevFixedCodeSmsSender : ISmsSender
{
    private readonly SmsOptions _options;
    private readonly ILogger<DevFixedCodeSmsSender> _logger;

    /// <summary>构造函数。</summary>
    public DevFixedCodeSmsSender(IOptions<SmsOptions> options, ILogger<DevFixedCodeSmsSender> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public Task SendAsync(Guid tenantId, string phoneNumber, string code, SmsPurpose purpose, CancellationToken cancellationToken = default)
    {
        if (!_options.DevMode)
            throw new InvalidOperationException("当前未配置生产短信通道，请在租户或部署配置中启用短信通道后再发送验证码。");

        _logger.LogInformation("开发模式短信发送（未真实发送）: TenantId={TenantId}, Phone={MaskedPhone}, Purpose={Purpose}", tenantId, MaskPhone(phoneNumber), purpose);
        return Task.CompletedTask;
    }

    /// <summary>手机号脱敏，避免日志输出完整手机号。</summary>
    private static string MaskPhone(string phoneNumber)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber) || phoneNumber.Length <= 4)
            return "****";
        return "****" + phoneNumber[^4..];
    }
}
