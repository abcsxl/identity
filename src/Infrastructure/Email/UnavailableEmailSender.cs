using abcsxl.identity.Application.Auth.Email;

namespace abcsxl.identity.Infrastructure.Email;

/// <summary>
/// 未配置邮件通道时的占位实现：发送即失败，避免生产环境静默把邮件正文写入日志。
/// </summary>
public sealed class UnavailableEmailSender : IEmailSender
{
    /// <inheritdoc />
    public Task SendAsync(string to, string subject, string htmlBody, CancellationToken cancellationToken = default)
        => throw new InvalidOperationException("未配置邮件通道，请设置 Email:Delivery 与 Email:Smtp 配置。");
}
