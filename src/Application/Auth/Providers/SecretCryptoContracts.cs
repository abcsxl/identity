namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// Secret 密文信封的可读元数据：用于迁移判断，不包含密钥或明文。
/// </summary>
public sealed record SecretEnvelopeInfo(string Kid, string DataAlgorithm, string WrapAlgorithm, bool IsLegacy);

/// <summary>
/// Secret 配置保护器：使用可插拔算法与密钥环做信封加密，密文可安全落库。
/// 业务层只依赖此接口，不出现具体算法类型。
/// </summary>
public interface ISecretProtector
{
    /// <summary>加密明文配置为密文信封字符串。</summary>
    string Protect(string plaintext);

    /// <summary>解密密文信封字符串为明文配置。</summary>
    string Unprotect(string ciphertext);

    /// <summary>读取密文信封的密钥标识与算法元数据。</summary>
    SecretEnvelopeInfo Inspect(string ciphertext);

    /// <summary>使用当前主密钥与算法重新包裹 DEK，不改变数据密文（主密钥轮换使用）。</summary>
    string Rewrap(string ciphertext);

    /// <summary>解出明文并使用当前数据算法与主密钥重新加密（算法迁移使用）。</summary>
    string Reencrypt(string ciphertext);

    /// <summary>当前新写入将使用的密钥标识与算法元数据。</summary>
    SecretEnvelopeInfo ActiveEnvelope { get; }
}

/// <summary>
/// 对称认证加密算法适配接口：具体实现只在基础设施适配层注册。
/// </summary>
public interface ISecretCipher
{
    /// <summary>算法标识（写入信封）。</summary>
    string Algorithm { get; }

    /// <summary>密钥长度（字节）。</summary>
    int KeySizeBytes { get; }

    /// <summary>nonce 长度（字节）。</summary>
    int NonceSizeBytes { get; }

    /// <summary>认证标签长度（字节）。</summary>
    int TagSizeBytes { get; }

    /// <summary>加密明文并返回密文与认证标签。</summary>
    (byte[] Ciphertext, byte[] Tag) Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData);

    /// <summary>校验认证标签并解密密文。</summary>
    byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> associatedData);
}

/// <summary>
/// 算法注册表：按信封中的算法标识查找适配器，未知算法明确报错。
/// </summary>
public interface ISecretCipherRegistry
{
    /// <summary>按算法标识查找；不存在返回 null。</summary>
    ISecretCipher? Find(string algorithm);

    /// <summary>获取指定算法，不存在时抛出明确异常。</summary>
    ISecretCipher GetRequired(string algorithm);
}

/// <summary>
/// Secret 主密钥环：按 kid 保存任意数量主密钥，ActiveKeyId 决定新写入。
/// </summary>
public interface ISecretKeyRing
{
    /// <summary>当前活跃主密钥条目。</summary>
    SecretKeyRingEntry Active { get; }

    /// <summary>按 kid 查找历史主密钥；不存在返回 null。</summary>
    SecretKeyRingEntry? Find(string kid);
}

/// <summary>主密钥环条目：kid、算法、密钥字节；IsLegacy 表示旧 Security:MasterKey。</summary>
public sealed record SecretKeyRingEntry(string Kid, string Algorithm, byte[] Key, bool IsLegacy);

/// <summary>Secret 迁移模式：Rewrap 仅换主密钥/kid，Reencrypt 同时换数据算法。</summary>
public enum SecretMigrationMode
{
    /// <summary>只重新包裹 DEK。</summary>
    Rewrap = 1,

    /// <summary>解出明文后按当前算法重新加密。</summary>
    Reencrypt = 2
}

/// <summary>Secret 迁移执行报告（仅计数，不含任何密文明细）。</summary>
public sealed record SecretMigrationReport(
    SecretMigrationMode Mode,
    int Scanned,
    int Migrated,
    int Skipped,
    int Failed,
    IReadOnlyList<string> Errors);

/// <summary>
/// Secret 存量密文分批迁移服务：扫描租户 Provider Secret 与租户私钥密文两个落点。
/// </summary>
public interface ISecretMigrationService
{
    /// <summary>按游标分批迁移所有存量密文，幂等可重入。</summary>
    Task<SecretMigrationReport> MigrateAsync(SecretMigrationMode mode, int batchSize = 100, CancellationToken cancellationToken = default);
}
