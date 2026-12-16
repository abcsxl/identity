namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// Secret 配置保护器：使用部署主密钥进行信封加密，密文可安全落库。
/// </summary>
public interface ISecretProtector
{
    /// <summary>加密明文配置为密文信封字符串。</summary>
    string Protect(string plaintext);

    /// <summary>解密密文信封字符串为明文配置。</summary>
    string Unprotect(string ciphertext);
}
