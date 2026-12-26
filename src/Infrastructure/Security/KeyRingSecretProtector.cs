using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using Microsoft.Extensions.Configuration;

namespace abcsxl.identity.Infrastructure.Security;

/// <summary>
/// 可插拔算法的信封 Secret 保护器：独立记录数据算法与 KEK 包裹算法，信封头参与 AEAD AAD，支持主密钥重包与算法迁移。
/// </summary>
public sealed class KeyRingSecretProtector : ISecretProtector
{
    private const int EnvelopeVersion = 2;
    private const int LegacyEnvelopeVersion = 1;
    private const string LegacyAlgorithm = "A256GCM";

    private readonly ISecretKeyRing _keyRing;
    private readonly ISecretCipherRegistry _ciphers;
    private readonly string _activeDataAlgorithm;

    /// <inheritdoc />
    public SecretEnvelopeInfo ActiveEnvelope { get; }

    /// <summary>构造函数：读取活跃密钥与数据算法，校验算法注册与密钥长度。</summary>
    public KeyRingSecretProtector(IConfiguration configuration, ISecretKeyRing keyRing, ISecretCipherRegistry ciphers)
    {
        _keyRing = keyRing;
        _ciphers = ciphers;
        var configuredDataAlgorithm = configuration["Security:Crypto:ActiveDataAlgorithm"]?.Trim();
        _activeDataAlgorithm = string.IsNullOrWhiteSpace(configuredDataAlgorithm)
            ? keyRing.Active.Algorithm
            : configuredDataAlgorithm;
        var dataCipher = ciphers.GetRequired(_activeDataAlgorithm);
        // DEK 长度随数据算法变化，按数据算法生成；活跃密钥算法单独由密钥环校验。
        _ = dataCipher;
        var wrapCipher = ciphers.GetRequired(keyRing.Active.Algorithm);
        if (keyRing.Active.Key.Length != wrapCipher.KeySizeBytes)
            throw new InvalidOperationException("活跃主密钥长度与包裹算法不匹配。");
        ActiveEnvelope = new SecretEnvelopeInfo(keyRing.Active.Kid, _activeDataAlgorithm, keyRing.Active.Algorithm, keyRing.Active.IsLegacy);
    }

    /// <inheritdoc />
    public string Protect(string plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        var active = _keyRing.Active;
        var dataCipher = _ciphers.GetRequired(_activeDataAlgorithm);
        var wrapCipher = _ciphers.GetRequired(active.Algorithm);
        var dataKey = RandomNumberGenerator.GetBytes(dataCipher.KeySizeBytes);
        try
        {
            var dataNonce = RandomNumberGenerator.GetBytes(dataCipher.NonceSizeBytes);
            var dataAad = BuildDataAad(EnvelopeVersion, dataCipher.Algorithm);
            var (dataCiphertext, dataTag) = dataCipher.Encrypt(
                dataKey,
                dataNonce,
                Encoding.UTF8.GetBytes(plaintext),
                dataAad);

            var wrapNonce = RandomNumberGenerator.GetBytes(wrapCipher.NonceSizeBytes);
            var wrapAad = BuildWrapAad(EnvelopeVersion, active.Kid, wrapCipher.Algorithm);
            var (wrappedKey, wrapTag) = wrapCipher.Encrypt(active.Key, wrapNonce, dataKey, wrapAad);

            return JsonSerializer.Serialize(new SecretEnvelope
            {
                V = EnvelopeVersion,
                Kid = active.Kid,
                DataAlg = dataCipher.Algorithm,
                WrapAlg = wrapCipher.Algorithm,
                DataV = EnvelopeVersion,
                Nonce = Convert.ToBase64String(dataNonce),
                Tag = Convert.ToBase64String(dataTag),
                Ciphertext = Convert.ToBase64String(dataCiphertext),
                WrappedKeyNonce = Convert.ToBase64String(wrapNonce),
                WrappedKeyTag = Convert.ToBase64String(wrapTag),
                WrappedKeyCiphertext = Convert.ToBase64String(wrappedKey)
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <inheritdoc />
    public string Unprotect(string ciphertext)
    {
        var envelope = ParseEnvelope(ciphertext);
        if (envelope.V == LegacyEnvelopeVersion)
            return UnprotectLegacy(envelope);

        if (envelope.V != EnvelopeVersion)
            throw new InvalidOperationException("Secret 密文版本不受支持。");
        if (string.IsNullOrWhiteSpace(envelope.Kid))
            throw new InvalidOperationException("Secret 密文缺少密钥标识 kid。");
        if (string.IsNullOrWhiteSpace(envelope.DataAlg) || string.IsNullOrWhiteSpace(envelope.WrapAlg))
            throw new InvalidOperationException("Secret 密文缺少算法标识。");

        var keyEntry = _keyRing.Find(envelope.Kid)
            ?? throw new InvalidOperationException($"未找到 Secret 主密钥: {envelope.Kid}。");
        var dataCipher = _ciphers.GetRequired(envelope.DataAlg);
        var wrapCipher = _ciphers.GetRequired(envelope.WrapAlg);
        if (!string.Equals(keyEntry.Algorithm, wrapCipher.Algorithm, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Secret 主密钥 {envelope.Kid} 的算法 {keyEntry.Algorithm} 与信封包裹算法 {envelope.WrapAlg} 不一致。");

        byte[] dataKey;
        try
        {
            dataKey = unwrapKey(keyEntry, wrapCipher, envelope);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            throw new InvalidOperationException("Secret 密钥解包失败，主密钥可能不匹配或密文被篡改。", ex);
        }

        try
        {
            try
            {
                var nonce = Convert.FromBase64String(envelope.Nonce);
                var tag = Convert.FromBase64String(envelope.Tag);
                var cipherBytes = Convert.FromBase64String(envelope.Ciphertext);
                var dataAad = ResolveDataAad(envelope);
                var plainBytes = dataCipher.Decrypt(dataKey, nonce, cipherBytes, tag, dataAad);
                return Encoding.UTF8.GetString(plainBytes);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            {
                throw new InvalidOperationException("Secret 解密失败，数据密钥不匹配或密文被篡改。", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <inheritdoc />
    public SecretEnvelopeInfo Inspect(string ciphertext)
    {
        var envelope = ParseEnvelope(ciphertext);
        if (envelope.V == LegacyEnvelopeVersion)
        {
            if (!string.Equals(envelope.Alg, LegacyAlgorithm, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("旧版 Secret 密文算法不受支持。");
            return new SecretEnvelopeInfo(SecretKeyRing.LegacyKid, LegacyAlgorithm, LegacyAlgorithm, true);
        }
        if (envelope.V != EnvelopeVersion)
            throw new InvalidOperationException("Secret 密文版本不受支持。");
        return new SecretEnvelopeInfo(envelope.Kid, envelope.DataAlg, envelope.WrapAlg, false);
    }

    /// <inheritdoc />
    public string Rewrap(string ciphertext)
    {
        var envelope = ParseEnvelope(ciphertext);
        var active = _keyRing.Active;
        var newWrapCipher = _ciphers.GetRequired(active.Algorithm);

        if (envelope.V == LegacyEnvelopeVersion)
        {
            var legacy = _keyRing.Find(SecretKeyRing.LegacyKid)
                ?? throw new InvalidOperationException("旧版 Secret 密文需要 legacy 主密钥，但当前密钥环未保留 Security:MasterKey。");
            var legacyWrap = _ciphers.GetRequired(LegacyAlgorithm);
            var legacyData = _ciphers.GetRequired(LegacyAlgorithm);
            var dataKey = unwrapLegacy(oldKey: legacy.Key, legacyWrap, envelope);
            try
            {
                var newNonce = RandomNumberGenerator.GetBytes(newWrapCipher.NonceSizeBytes);
                var newAad = BuildWrapAad(EnvelopeVersion, active.Kid, newWrapCipher.Algorithm);
                var (wrappedKey, wrapTag) = newWrapCipher.Encrypt(active.Key, newNonce, dataKey, newAad);
                return JsonSerializer.Serialize(new SecretEnvelope
                {
                    V = EnvelopeVersion,
                    Kid = active.Kid,
                    DataAlg = legacyData.Algorithm,
                    WrapAlg = newWrapCipher.Algorithm,
                    // 旧数据密文使用无 AAD 的 v1 数据格式；Rewrap 不改变数据密文，显式保留其数据格式版本。
                    DataV = LegacyEnvelopeVersion,
                    Nonce = envelope.Nonce,
                    Tag = envelope.Tag,
                    Ciphertext = envelope.Ciphertext,
                    WrappedKeyNonce = Convert.ToBase64String(newNonce),
                    WrappedKeyTag = Convert.ToBase64String(wrapTag),
                    WrappedKeyCiphertext = Convert.ToBase64String(wrappedKey)
                });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dataKey);
            }
        }

        if (envelope.V != EnvelopeVersion)
            throw new InvalidOperationException("Secret 密文版本不受支持。");
        var oldKey = _keyRing.Find(envelope.Kid) ?? throw new InvalidOperationException($"未找到 Secret 主密钥: {envelope.Kid}。");
        var oldWrapCipher = _ciphers.GetRequired(envelope.WrapAlg);
        if (!string.Equals(oldKey.Algorithm, oldWrapCipher.Algorithm, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Secret 主密钥 {envelope.Kid} 的算法 {oldKey.Algorithm} 与信封包裹算法 {envelope.WrapAlg} 不一致。");
        var dataKeyV2 = unwrapKey(oldKey, oldWrapCipher, envelope);
        try
        {
            var newNonce = RandomNumberGenerator.GetBytes(newWrapCipher.NonceSizeBytes);
            var newAad = BuildWrapAad(EnvelopeVersion, active.Kid, newWrapCipher.Algorithm);
            var (wrappedKey, wrapTag) = newWrapCipher.Encrypt(active.Key, newNonce, dataKeyV2, newAad);
            return JsonSerializer.Serialize(new SecretEnvelope
            {
                V = EnvelopeVersion,
                Kid = active.Kid,
                DataAlg = envelope.DataAlg,
                WrapAlg = newWrapCipher.Algorithm,
                DataV = envelope.DataV == 0 ? EnvelopeVersion : envelope.DataV,
                Nonce = envelope.Nonce,
                Tag = envelope.Tag,
                Ciphertext = envelope.Ciphertext,
                WrappedKeyNonce = Convert.ToBase64String(newNonce),
                WrappedKeyTag = Convert.ToBase64String(wrapTag),
                WrappedKeyCiphertext = Convert.ToBase64String(wrappedKey)
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKeyV2);
        }
    }

    /// <inheritdoc />
    public string Reencrypt(string ciphertext)
        => Protect(Unprotect(ciphertext));

    /// <summary>解包 v2 信封的 DEK。</summary>
    private static byte[] unwrapKey(SecretKeyRingEntry keyEntry, ISecretCipher wrapCipher, SecretEnvelope envelope)
    {
        var nonce = Convert.FromBase64String(envelope.WrappedKeyNonce);
        var tag = Convert.FromBase64String(envelope.WrappedKeyTag);
        var wrapped = Convert.FromBase64String(envelope.WrappedKeyCiphertext);
        return wrapCipher.Decrypt(keyEntry.Key, nonce, wrapped, tag, BuildWrapAad(envelope.V, keyEntry.Kid, wrapCipher.Algorithm));
    }

    /// <summary>解包旧版 v1 信封的 DEK（无 AAD、无 kid）。</summary>
    private static byte[] unwrapLegacy(byte[] oldKey, ISecretCipher wrapCipher, SecretEnvelope envelope)
    {
        try
        {
            var nonce = Convert.FromBase64String(envelope.WrappedKeyNonce);
            var tag = Convert.FromBase64String(envelope.WrappedKeyTag);
            var wrapped = Convert.FromBase64String(envelope.WrappedKeyCiphertext);
            return wrapCipher.Decrypt(oldKey, nonce, wrapped, tag, ReadOnlySpan<byte>.Empty);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            throw new InvalidOperationException("旧版 Secret 密钥解包失败，主密钥可能不匹配或密文被篡改。", ex);
        }
    }

    /// <summary>解密旧版 v1 信封（Alg=A256GCM，无 kid/AAD）。</summary>
    private string UnprotectLegacy(SecretEnvelope envelope)
    {
        if (!string.Equals(envelope.Alg, LegacyAlgorithm, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("旧版 Secret 密文算法不受支持。");
        var legacy = _keyRing.Find(SecretKeyRing.LegacyKid)
            ?? throw new InvalidOperationException("旧版 Secret 密文需要 legacy 主密钥，但当前密钥环未保留 Security:MasterKey。");
        var cipher = _ciphers.GetRequired(LegacyAlgorithm);
        var dataKey = unwrapLegacy(legacy.Key, cipher, envelope);
        try
        {
            try
            {
                var nonce = Convert.FromBase64String(envelope.Nonce);
                var tag = Convert.FromBase64String(envelope.Tag);
                var cipherBytes = Convert.FromBase64String(envelope.Ciphertext);
                var plainBytes = cipher.Decrypt(dataKey, nonce, cipherBytes, tag, ReadOnlySpan<byte>.Empty);
                return Encoding.UTF8.GetString(plainBytes);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            {
                throw new InvalidOperationException("旧版 Secret 解密失败，主密钥可能不匹配或密文被篡改。", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <summary>解析并做基础字段校验的信封。</summary>
    private static SecretEnvelope ParseEnvelope(string ciphertext)
    {
        if (string.IsNullOrWhiteSpace(ciphertext))
            throw new InvalidOperationException("Secret 密文为空。");
        SecretEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SecretEnvelope>(ciphertext);
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("Secret 密文格式无效。", ex);
        }
        if (envelope is null)
            throw new InvalidOperationException("Secret 密文格式无效。");
        return envelope;
    }

    /// <summary>按信封数据格式版本选择 AAD；保留自旧密文的 v1 数据不使用 AAD。</summary>
    private static byte[] ResolveDataAad(SecretEnvelope envelope)
        => envelope.DataV == LegacyEnvelopeVersion
            ? ReadOnlySpan<byte>.Empty.ToArray()
            : BuildDataAad(EnvelopeVersion, envelope.DataAlg);

    /// <summary>数据密文 AAD：绑定数据格式版本与数据算法，不绑定 kid，便于主密钥重包。</summary>
    private static byte[] BuildDataAad(int version, string dataAlgorithm)
        => Encoding.UTF8.GetBytes($"v{version}|data={dataAlgorithm}");

    /// <summary>DEK 包裹 AAD：绑定信封版本、kid 与包裹算法，防止算法降级与跨密钥替换。</summary>
    private static byte[] BuildWrapAad(int version, string kid, string wrapAlgorithm)
        => Encoding.UTF8.GetBytes($"v{version}|kid={kid}|wrap={wrapAlgorithm}");

    /// <summary>Secret 密文信封 JSON 结构（v1 兼容 Alg 字段，v2 使用 DataAlg/WrapAlg/Kid）。</summary>
    private sealed class SecretEnvelope
    {
        /// <summary>版本号。</summary>
        public int V { get; set; }

        /// <summary>旧版 v1 算法字段。</summary>
        public string? Alg { get; set; }

        /// <summary>新版主密钥标识。</summary>
        public string Kid { get; set; } = string.Empty;

        /// <summary>新版数据加密算法。</summary>
        public string DataAlg { get; set; } = string.Empty;

        /// <summary>新版主密钥包裹算法。</summary>
        public string WrapAlg { get; set; } = string.Empty;

        /// <summary>数据密文格式版本：1 无 AAD（旧密文），2 带绑定 AAD。</summary>
        public int DataV { get; set; }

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

