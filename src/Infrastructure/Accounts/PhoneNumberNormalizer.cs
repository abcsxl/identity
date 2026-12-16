using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Phone;
using Microsoft.Extensions.Configuration;
using PhoneNumbers;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 基于 libphonenumber 的手机号归一化实现：按配置默认区域解析并规范为 E.164。
/// </summary>
public sealed class PhoneNumberNormalizer : IPhoneNumberNormalizer
{
    private readonly PhoneNumberUtil _phoneNumberUtil = PhoneNumberUtil.GetInstance();
    private readonly string _defaultRegion;

    /// <summary>构造函数，读取 Phone:DefaultRegion（默认 CN）。</summary>
    public PhoneNumberNormalizer(IConfiguration configuration)
    {
        var region = configuration["Phone:DefaultRegion"];
        _defaultRegion = string.IsNullOrWhiteSpace(region) ? "CN" : region.Trim().ToUpperInvariant();
    }

    /// <inheritdoc />
    public string Normalize(string phoneNumber)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber))
            throw new AuthOperationException("PHONE_INVALID", "手机号格式无效。");

        try
        {
            var parsed = _phoneNumberUtil.Parse(phoneNumber.Trim(), _defaultRegion);
            if (!_phoneNumberUtil.IsValidNumber(parsed))
                throw new AuthOperationException("PHONE_INVALID", "手机号格式无效。");
            return _phoneNumberUtil.Format(parsed, PhoneNumberFormat.E164);
        }
        catch (NumberParseException)
        {
            throw new AuthOperationException("PHONE_INVALID", "手机号格式无效。");
        }
    }
}
