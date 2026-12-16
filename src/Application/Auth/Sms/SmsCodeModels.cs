using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Sms;

/// <summary>
/// 短信验证码服务：发送频控、验证码哈希存储、消费与只校验不消费。
/// </summary>
public interface ISmsCodeService
{
    /// <summary>发送验证码并写入验证码记录，返回验证码有效期秒数。</summary>
    Task<int> SendCodeAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, CancellationToken cancellationToken = default);

    /// <summary>校验并消费验证码；失败抛出 SMS_INVALID，超频抛出 SMS_RATE_LIMITED。</summary>
    Task ValidateAndConsumeAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code, CancellationToken cancellationToken = default);

    /// <summary>校验验证码但不消费（用于撞号合并前置确认）；失败抛出 SMS_INVALID。</summary>
    Task PeekValidateAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code, CancellationToken cancellationToken = default);
}
