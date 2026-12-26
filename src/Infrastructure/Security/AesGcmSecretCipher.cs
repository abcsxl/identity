using System.Security.Cryptography;
using abcsxl.identity.Application.Auth.Providers;

namespace abcsxl.identity.Infrastructure.Security;

/// <summary>
/// AES-256-GCM 算法适配器：只在本层出现具体 AES 类型。
/// </summary>
public sealed class AesGcmSecretCipher : ISecretCipher
{
    /// <summary>算法标识。</summary>
    public const string AlgorithmId = "A256GCM";

    /// <inheritdoc />
    public string Algorithm => AlgorithmId;

    /// <inheritdoc />
    public int KeySizeBytes => 32;

    /// <inheritdoc />
    public int NonceSizeBytes => 12;

    /// <inheritdoc />
    public int TagSizeBytes => 16;

    /// <inheritdoc />
    public (byte[] Ciphertext, byte[] Tag) Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSizeBytes];
        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return (ciphertext, tag);
    }

    /// <inheritdoc />
    public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        var plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }
}
