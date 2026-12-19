using abcsxl.identity.Application.Auth.Email;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Email;

/// <summary>
/// 开发/测试用邮件发送：只写日志，不真正投递，便于没有邮件通道时联调。
/// </summary>
public sealed class LogEmailSender : IEmailSender
{
    private readonly ILogger<LogEmailSender> _logger;

    /// <summary>构造函数。</summary>
    public LogEmailSender(ILogger<LogEmailSender> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public Task SendAsync(string to, string subject, string htmlBody, CancellationToken cancellationToken = default)
    {
        _logger.LogInformation("邮件未真实发送（模拟）：To={To}, Subject={Subject}, Body={Body}", to, subject, htmlBody);
        return Task.CompletedTask;
    }
}
