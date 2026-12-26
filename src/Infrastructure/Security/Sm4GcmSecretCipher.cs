using abcsxl.identity.Application.Auth.Providers;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace abcsxl.identity.Infrastructure.Security;

/// <summary>
/// SM4-GCM 算法适配器：使用 BouncyCastle 实现，仅在适配层引用国密库。
/// </summary>
public sealed class Sm4GcmSecretCipher : ISecretCipher
{
    /// <summary>算法标识。</summary>
    public const string AlgorithmId = "SM4GCM";
    private const int Sm4KeySizeBytes = 16;
    private const int Sm4NonceSizeBytes = 12;
    private const int Sm4TagSizeBytes = 16;

    /// <inheritdoc />
    public string Algorithm => AlgorithmId;

    /// <inheritdoc />
    public int KeySizeBytes => Sm4KeySizeBytes;

    /// <inheritdoc />
    public int NonceSizeBytes => Sm4NonceSizeBytes;

    /// <inheritdoc />
    public int TagSizeBytes => Sm4TagSizeBytes;

    /// <inheritdoc />
    public (byte[] Ciphertext, byte[] Tag) Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var combined = Process(true, key, nonce, plaintext.ToArray(), associatedData);
        var tag = combined[^Sm4TagSizeBytes..];
        var ciphertext = combined[..^Sm4TagSizeBytes];
        return (ciphertext, tag);
    }

    /// <inheritdoc />
    public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        var combined = new byte[ciphertext.Length + tag.Length];
        ciphertext.CopyTo(combined);
        tag.CopyTo(combined.AsSpan(ciphertext.Length));
        return Process(false, key, nonce, combined, associatedData);
    }

    /// <summary>执行 SM4-GCM 加解密；GCM 输出为密文后附认证标签。</summary>
    private static byte[] Process(bool forEncryption, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, byte[] input, ReadOnlySpan<byte> associatedData)
    {
        var cipher = new GcmBlockCipher(new SM4Engine());
        var parameters = new AeadParameters(
            new KeyParameter(key.ToArray()),
            Sm4TagSizeBytes * 8,
            nonce.ToArray(),
            associatedData.Length == 0 ? null : associatedData.ToArray());
        cipher.Init(forEncryption, parameters);
        var output = new byte[cipher.GetOutputSize(input.Length)];
        var length = cipher.ProcessBytes(input, 0, input.Length, output, 0);
        cipher.DoFinal(output, length);
        return output;
    }
}

/// <summary>
/// 算法注册表实现：由 DI 注册全部可用算法适配器，业务层按算法标识选择。
/// </summary>
public sealed class SecretCipherRegistry : ISecretCipherRegistry
{
    private readonly IReadOnlyDictionary<string, ISecretCipher> _ciphers;

    /// <summary>构造注册表。</summary>
    public SecretCipherRegistry(IEnumerable<ISecretCipher> ciphers)
    {
        _ciphers = ciphers.ToDictionary(x => x.Algorithm, StringComparer.OrdinalIgnoreCase);
    }

    /// <inheritdoc />
    public ISecretCipher? Find(string algorithm)
        => string.IsNullOrWhiteSpace(algorithm) ? null : _ciphers.GetValueOrDefault(algorithm.Trim());

    /// <inheritdoc />
    public ISecretCipher GetRequired(string algorithm)
        => Find(algorithm) ?? throw new InvalidOperationException($"不支持的 Secret 加密算法: {algorithm}");
}
