using System.Security.Cryptography;
using System.Text;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Domain.Enums;
using Microsoft.Extensions.Configuration;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 短信验证码摘要器实现：优先使用独立 Security:SmsCodeHashKey，未配置时兼容派生自旧 Security:MasterKey 的口径；支持 HMACSHA256 与 HMACSM3。
/// </summary>
public sealed class HmacSmsCodeHasher : ISmsCodeHasher
{
    /// <summary>默认摘要算法。</summary>
    public const string DefaultAlgorithm = "HMACSHA256";

    private readonly byte[] _hashKey;
    private readonly bool _useHmacSm3;

    /// <summary>构造函数：读取并校验独立摘要密钥与算法。</summary>
    public HmacSmsCodeHasher(IConfiguration configuration)
    {
        var algorithm = configuration["Security:SmsCodeHashAlgorithm"]?.Trim();
        _useHmacSm3 = string.Equals(algorithm, "HMACSM3", StringComparison.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(algorithm)
            && !string.Equals(algorithm, DefaultAlgorithm, StringComparison.OrdinalIgnoreCase)
            && !_useHmacSm3)
        {
            throw new InvalidOperationException($"不支持的短信摘要算法: {algorithm}，仅支持 HMACSHA256 或 HMACSM3。");
        }

        var configuredKey = configuration["Security:SmsCodeHashKey"];
        if (!string.IsNullOrWhiteSpace(configuredKey))
        {
            try
            {
                _hashKey = Convert.FromBase64String(configuredKey.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException("Security:SmsCodeHashKey 不是合法的 Base64 字符串。", ex);
            }
            if (_hashKey.Length < 16)
                throw new InvalidOperationException("Security:SmsCodeHashKey 至少需要 16 字节。");
            return;
        }

        // 兼容旧口径：未配置独立摘要密钥时由旧 MasterKey 派生，保证存量未过期验证码仍可校验。
        var masterKey = configuration["Security:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
            throw new InvalidOperationException("缺少配置 Security:SmsCodeHashKey（或旧 Security:MasterKey），无法初始化短信验证码摘要密钥。");
        _hashKey = SHA256.HashData(Encoding.UTF8.GetBytes("sms-code:" + masterKey));
    }

    /// <inheritdoc />
    public string ComputeHash(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code)
    {
        var input = Encoding.UTF8.GetBytes($"{tenantId:N}|{phoneNumber}|{(int)purpose}|{code}");
        if (!_useHmacSm3)
            return Convert.ToBase64String(HMACSHA256.HashData(_hashKey, input));

        var mac = new HMac(new SM3Digest());
        mac.Init(new KeyParameter(_hashKey));
        mac.BlockUpdate(input, 0, input.Length);
        var output = new byte[mac.GetMacSize()];
        mac.DoFinal(output, 0);
        return Convert.ToBase64String(output);
    }
}
