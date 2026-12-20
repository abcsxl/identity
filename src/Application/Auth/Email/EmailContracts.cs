namespace abcsxl.identity.Application.Auth.Email;

/// <summary>
/// 邮件发送抽象：具体通道由部署配置决定（SMTP 或开发期日志模拟）。
/// 认证服务本身不内置邮件服务商，需要投递能力时接入实现即可。
/// </summary>
public interface IEmailSender
{
    /// <summary>发送 HTML 邮件。</summary>
    Task SendAsync(string to, string subject, string htmlBody, CancellationToken cancellationToken = default);
}
