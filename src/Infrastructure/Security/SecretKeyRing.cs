using abcsxl.identity.Application.Auth.Providers;
using Microsoft.Extensions.Configuration;

namespace abcsxl.identity.Infrastructure.Security;

/// <summary>
/// Secret 主密钥环：读取 Security:Crypto 配置；未配置密钥环时以旧 Security:MasterKey 作为 legacy 条目兼容历史密文。
/// </summary>
public sealed class SecretKeyRing : ISecretKeyRing
{
    /// <summary>旧单主密钥的虚拟 kid。</summary>
    public const string LegacyKid = "legacy";

    private readonly Dictionary<string, SecretKeyRingEntry> _entries;

    /// <inheritdoc />
    public SecretKeyRingEntry Active { get; }

    /// <summary>从配置加载活跃密钥与任意数量历史密钥；每个密钥按算法校验长度。</summary>
    public SecretKeyRing(IConfiguration configuration, ISecretCipherRegistry cipherRegistry)
    {
        _entries = new Dictionary<string, SecretKeyRingEntry>(StringComparer.Ordinal);
        var activeKeyId = configuration["Security:Crypto:ActiveKeyId"]?.Trim();
        var keysSection = configuration.GetSection("Security:Crypto:Keys");

        // 旧单主密钥配置（Security:MasterKey）同时视为 legacy kid，用于兼容 v1 密文读取与迁移。
        var legacyConfigured = configuration["Security:MasterKey"];
        if (!string.IsNullOrWhiteSpace(legacyConfigured))
        {
            var legacyDataKey = DecodeAndValidateKey(cipherRegistry, AesGcmSecretCipher.AlgorithmId, legacyConfigured, "Security:MasterKey");
            _entries[LegacyKid] = new SecretKeyRingEntry(LegacyKid, AesGcmSecretCipher.AlgorithmId, legacyDataKey, true);
        }

        if (!string.IsNullOrWhiteSpace(activeKeyId))
        {
            foreach (var child in keysSection.GetChildren())
            {
                var kid = child.Key?.Trim();
                if (string.IsNullOrWhiteSpace(kid))
                    continue;
                if (!string.IsNullOrWhiteSpace(legacyConfigured) && string.Equals(kid, LegacyKid, StringComparison.Ordinal))
                    throw new InvalidOperationException($"Security:Crypto:Keys:{kid} 与旧 Security:MasterKey 的保留标识冲突，请为密钥环使用其他 kid。");
                var algorithm = child["Algorithm"]?.Trim();
                if (string.IsNullOrWhiteSpace(algorithm))
                    throw new InvalidOperationException($"Security:Crypto:Keys:{kid}:Algorithm 不能为空。");
                var key = DecodeAndValidateKey(cipherRegistry, algorithm, child["Key"], $"Security:Crypto:Keys:{kid}:Key");
                _entries[kid] = new SecretKeyRingEntry(kid, algorithm, key, false);
            }

            if (!_entries.TryGetValue(activeKeyId, out var active))
                throw new InvalidOperationException($"Security:Crypto:ActiveKeyId={activeKeyId} 在 Security:Crypto:Keys 中不存在。");

            var activeDataAlgorithm = configuration["Security:Crypto:ActiveDataAlgorithm"]?.Trim();
            if (!string.IsNullOrWhiteSpace(activeDataAlgorithm))
                cipherRegistry.GetRequired(activeDataAlgorithm);
            Active = active;
            return;
        }

        // 兼容旧配置：单把 Security:MasterKey 视为 legacy AES 密钥，新写入沿用旧算法但带 legacy kid。
        var legacyKey = DecodeAndValidateKey(cipherRegistry, AesGcmSecretCipher.AlgorithmId, configuration["Security:MasterKey"], "Security:MasterKey");
        var legacy = new SecretKeyRingEntry(LegacyKid, AesGcmSecretCipher.AlgorithmId, legacyKey, true);
        _entries[LegacyKid] = legacy;
        Active = legacy;
    }

    /// <inheritdoc />
    public SecretKeyRingEntry? Find(string kid)
        => string.IsNullOrWhiteSpace(kid) ? null : _entries.GetValueOrDefault(kid.Trim());

    /// <summary>Base64 解码密钥并按算法声明的密钥长度严格校验。</summary>
    private static byte[] DecodeAndValidateKey(ISecretCipherRegistry cipherRegistry, string algorithm, string? base64, string configPath)
    {
        if (string.IsNullOrWhiteSpace(base64))
            throw new InvalidOperationException($"缺少配置 {configPath}（Base64 编码主密钥）。");
        var cipher = cipherRegistry.GetRequired(algorithm);
        byte[] key;
        try
        {
            key = Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"配置 {configPath} 不是合法的 Base64 字符串。", ex);
        }
        if (key.Length != cipher.KeySizeBytes)
            throw new InvalidOperationException($"配置 {configPath} 长度必须为 {cipher.KeySizeBytes} 字节（算法 {algorithm}）。");
        return key;
    }
}
