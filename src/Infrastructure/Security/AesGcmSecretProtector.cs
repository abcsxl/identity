using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using Microsoft.Extensions.Configuration;

namespace abcsxl.identity.Infrastructure.Security;

/// <summary>
/// 信封加密 Secret 保护器：随机 DEK 加密明文，部署主密钥（KEK）加密 DEK，密文以 JSON 信封存储。
/// </summary>
public sealed class AesGcmSecretProtector : ISecretProtector
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private const int EnvelopeVersion = 1;

    private readonly byte[] _masterKey;

    /// <summary>从配置 Security:MasterKey（Base64 32 字节）加载部署主密钥。</summary>
    public AesGcmSecretProtector(IConfiguration configuration)
    {
        var masterKeyBase64 = configuration["Security:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKeyBase64))
            throw new InvalidOperationException("缺少配置 Security:MasterKey（Base64 编码的 32 字节主密钥）。");

        try
        {
            _masterKey = Convert.FromBase64String(masterKeyBase64);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException("Security:MasterKey 不是合法的 Base64 字符串。", ex);
        }

        if (_masterKey.Length != KeySize)
            throw new InvalidOperationException("Security:MasterKey 必须为 32 字节（AES-256）。");
    }

    /// <inheritdoc />
    public string Protect(string plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        var dataKey = RandomNumberGenerator.GetBytes(KeySize);
        try
        {
            var plainBytes = Encoding.UTF8.GetBytes(plaintext);
            var dataNonce = RandomNumberGenerator.GetBytes(NonceSize);
            var dataTag = new byte[TagSize];
            var cipherBytes = new byte[plainBytes.Length];
            using (var dataAes = new AesGcm(dataKey, TagSize))
            {
                dataAes.Encrypt(dataNonce, plainBytes, cipherBytes, dataTag);
            }

            var wrapNonce = RandomNumberGenerator.GetBytes(NonceSize);
            var wrapTag = new byte[TagSize];
            var wrappedKey = new byte[dataKey.Length];
            using (var masterAes = new AesGcm(_masterKey, TagSize))
            {
                masterAes.Encrypt(wrapNonce, dataKey, wrappedKey, wrapTag);
            }

            var envelope = new SecretEnvelope
            {
                V = EnvelopeVersion,
                Alg = "A256GCM",
                Nonce = Convert.ToBase64String(dataNonce),
                Tag = Convert.ToBase64String(dataTag),
                Ciphertext = Convert.ToBase64String(cipherBytes),
                WrappedKeyNonce = Convert.ToBase64String(wrapNonce),
                WrappedKeyTag = Convert.ToBase64String(wrapTag),
                WrappedKeyCiphertext = Convert.ToBase64String(wrappedKey)
            };
            return JsonSerializer.Serialize(envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <inheritdoc />
    public string Unprotect(string ciphertext)
    {
        if (string.IsNullOrWhiteSpace(ciphertext))
            throw new InvalidOperationException("密文为空。");

        SecretEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SecretEnvelope>(ciphertext);
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("Secret 密文格式无效。", ex);
        }

        if (envelope is null || envelope.V != EnvelopeVersion || envelope.Alg != "A256GCM")
            throw new InvalidOperationException("Secret 密文版本或算法不受支持。");

        try
        {
            var dataKey = new byte[KeySize];
            var wrappedKeyBytes = Convert.FromBase64String(envelope.WrappedKeyCiphertext);
            var wrapNonce = Convert.FromBase64String(envelope.WrappedKeyNonce);
            var wrapTag = Convert.FromBase64String(envelope.WrappedKeyTag);
            using (var masterAes = new AesGcm(_masterKey, TagSize))
            {
                masterAes.Decrypt(wrapNonce, wrappedKeyBytes, wrapTag, dataKey);
            }

            try
            {
                var dataNonce = Convert.FromBase64String(envelope.Nonce);
                var dataTag = Convert.FromBase64String(envelope.Tag);
                var cipherBytes = Convert.FromBase64String(envelope.Ciphertext);
                var plainBytes = new byte[cipherBytes.Length];
                using (var dataAes = new AesGcm(dataKey, TagSize))
                {
                    dataAes.Decrypt(dataNonce, cipherBytes, dataTag, plainBytes);
                }
                return Encoding.UTF8.GetString(plainBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dataKey);
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            throw new InvalidOperationException("Secret 解密失败，主密钥可能不匹配或密文被篡改。", ex);
        }
    }

    /// <summary>Secret 密文信封 JSON 结构。</summary>
    private sealed class SecretEnvelope
    {
        /// <summary>版本号。</summary>
        public int V { get; set; }

        /// <summary>算法标识。</summary>
        public string Alg { get; set; } = string.Empty;

        /// <summary>数据密文 nonce（Base64）。</summary>
        public string Nonce { get; set; } = string.Empty;

        /// <summary>数据密文认证标签（Base64）。</summary>
        public string Tag { get; set; } = string.Empty;

        /// <summary>数据密文（Base64）。</summary>
        public string Ciphertext { get; set; } = string.Empty;

        /// <summary>DEK 包装 nonce（Base64）。</summary>
        public string WrappedKeyNonce { get; set; } = string.Empty;

        /// <summary>DEK 包装认证标签（Base64）。</summary>
        public string WrappedKeyTag { get; set; } = string.Empty;

        /// <summary>DEK 包装密文（Base64）。</summary>
        public string WrappedKeyCiphertext { get; set; } = string.Empty;
    }
}
