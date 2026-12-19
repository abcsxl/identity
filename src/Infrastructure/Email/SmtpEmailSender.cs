using System.Net;
using System.Net.Mail;
using abcsxl.identity.Application.Auth.Email;
using Microsoft.Extensions.Configuration;

namespace abcsxl.identity.Infrastructure.Email;

/// <summary>
/// SMTP 邮件发送实现，读取 Email:Smtp:* 配置。
/// </summary>
public sealed class SmtpEmailSender : IEmailSender
{
    private readonly IConfiguration _configuration;

    /// <summary>构造函数。</summary>
    public SmtpEmailSender(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    /// <inheritdoc />
    public async Task SendAsync(string to, string subject, string htmlBody, CancellationToken cancellationToken = default)
    {
        var host = _configuration["Email:Smtp:Host"];
        if (string.IsNullOrWhiteSpace(host))
            throw new InvalidOperationException("缺少 Email:Smtp:Host 配置。");
        var from = _configuration["Email:Smtp:From"];
        if (string.IsNullOrWhiteSpace(from))
            throw new InvalidOperationException("缺少 Email:Smtp:From 配置。");
        var port = int.TryParse(_configuration["Email:Smtp:Port"], out var parsedPort) ? parsedPort : 587;

        using var message = new MailMessage(from, to, subject, htmlBody) { IsBodyHtml = true };
        using var client = new SmtpClient(host, port)
        {
            EnableSsl = !string.Equals(_configuration["Email:Smtp:EnableSsl"], "false", StringComparison.OrdinalIgnoreCase)
        };
        var userName = _configuration["Email:Smtp:UserName"];
        if (!string.IsNullOrWhiteSpace(userName))
            client.Credentials = new NetworkCredential(userName, _configuration["Email:Smtp:Password"]);

        await client.SendMailAsync(message, cancellationToken);
    }
}
