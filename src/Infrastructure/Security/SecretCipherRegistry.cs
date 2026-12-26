using abcsxl.identity.Application.Auth.Providers;

namespace abcsxl.identity.Infrastructure.Security;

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
