namespace abcsxl.identity.Application.Auth.Phone;

/// <summary>
/// 手机号归一化服务：将用户输入手机号规范为 E.164 格式。
/// </summary>
public interface IPhoneNumberNormalizer
{
    /// <summary>归一化手机号；格式无效时抛出 AuthOperationException(PHONE_INVALID)。</summary>
    string Normalize(string phoneNumber);
}
