using System.Security.Cryptography;
using System.Text;
using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Sms;

/// <summary>
/// 短信验证码摘要器接口：摘要算法与密钥独立于主密钥，便于单独轮换和后续切换国密摘要。
/// </summary>
public interface ISmsCodeHasher
{
    /// <summary>计算手机号 + 用途 + 验证码的不可逆摘要（Base64）。</summary>
    string ComputeHash(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code);
}
