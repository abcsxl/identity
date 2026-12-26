using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Infrastructure.Security;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Identity.Tests;

/// <summary>Secret 加密与密钥环/算法迁移测试。</summary>
public class AesGcmSecretProtectorTests
{
    private static KeyRingSecretProtector Create(Dictionary<string, string?> values)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var registry = new SecretCipherRegistry([new AesGcmSecretCipher(), new Sm4GcmSecretCipher()]);
        var keyRing = new SecretKeyRing(configuration, registry);
        return new KeyRingSecretProtector(configuration, keyRing, registry);
    }

    private static KeyRingSecretProtector CreateLegacy(byte fill)
    {
        var key = Convert.ToBase64String(Enumerable.Repeat(fill, 32).ToArray());
        return Create(new Dictionary<string, string?> { ["Security:MasterKey"] = key });
    }

    private static KeyRingSecretProtector CreateAes(byte fill)
    {
        var key = Convert.ToBase64String(Enumerable.Repeat(fill, 32).ToArray());
        return Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "aes-1",
            ["Security:Crypto:Keys:aes-1:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:aes-1:Key"] = key
        });
    }

    /// <summary>AES 活跃密钥加解密并随机化，信封记录 kid 与算法。</summary>
    [Fact]
    public void Protect_RoundTrips_AndInspectExposesMetadata()
    {
        var protector = CreateAes(7);
        var first = protector.Protect("app-secret-value");
        var second = protector.Protect("app-secret-value");
        Assert.NotEqual(first, second);
        Assert.Equal("app-secret-value", protector.Unprotect(first));
        var info = protector.Inspect(first);
        Assert.Equal("aes-1", info.Kid);
        Assert.Equal("A256GCM", info.DataAlgorithm);
        Assert.False(info.IsLegacy);
    }

    /// <summary>SM4 数据算法适配器可用，且不依赖密钥环算法。</summary>
    [Fact]
    public void Protect_WithSm4DataAlgorithm_RoundTrips()
    {
        var key = Convert.ToBase64String(Enumerable.Repeat((byte)9, 32).ToArray());
        var protector = Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "aes-1",
            ["Security:Crypto:Keys:aes-1:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:aes-1:Key"] = key,
            ["Security:Crypto:ActiveDataAlgorithm"] = "SM4GCM"
        });
        var ciphertext = protector.Protect("sm4-secret");
        var info = protector.Inspect(ciphertext);
        Assert.Equal("SM4GCM", info.DataAlgorithm);
        Assert.Equal("A256GCM", info.WrapAlgorithm);
        Assert.Equal("sm4-secret", protector.Unprotect(ciphertext));
    }

    /// <summary>Key 长度与算法不匹配时拒绝启动。</summary>
    [Fact]
    public void Constructor_WrongKeyLength_Throws()
    {
        var key16 = Convert.ToBase64String(new byte[16]);
        var ex = Assert.Throws<InvalidOperationException>(() => Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "bad",
            ["Security:Crypto:Keys:bad:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:bad:Key"] = key16
        }));
        Assert.Contains("长度", ex.Message);
    }

    /// <summary>未知 kid 与篡改密文必须明确失败。</summary>
    [Fact]
    public void Unprotect_TamperedOrWrongKey_Throws()
    {
        var ciphertext = CreateAes(7).Protect("secret");
        Assert.Throws<InvalidOperationException>(() => CreateAes(8).Unprotect(ciphertext));
        var tampered = ciphertext.Replace("\"Ciphertext\":\"", "\"Ciphertext\":\"A");
        Assert.Throws<InvalidOperationException>(() => CreateAes(7).Unprotect(tampered));
    }

    /// <summary>旧 v1 信封在保留 MasterKey 时可解密，且 Rewrap 只重包 DEK。</summary>
    [Fact]
    public void LegacyEnvelope_Unprotects_AndRewrapsWithoutReencrypt()
    {
        var legacyKey = Enumerable.Repeat((byte)3, 32).ToArray();
        var legacy = CreateLegacy(3);
        var oldCiphertext = BuildLegacyEnvelope(legacyKey, "legacy-secret");
        Assert.True(legacy.Inspect(oldCiphertext).IsLegacy);
        Assert.Equal("legacy-secret", legacy.Unprotect(oldCiphertext));

        var newKey = Convert.ToBase64String(Enumerable.Repeat((byte)4, 32).ToArray());
        var next = Create(new Dictionary<string, string?>
        {
            ["Security:MasterKey"] = Convert.ToBase64String(legacyKey),
            ["Security:Crypto:ActiveKeyId"] = "aes-2",
            ["Security:Crypto:Keys:aes-2:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:aes-2:Key"] = newKey
        });
        var rewrapped = next.Rewrap(oldCiphertext);
        Assert.Equal("aes-2", next.Inspect(rewrapped).Kid);
        Assert.Equal("legacy-secret", next.Unprotect(rewrapped));
        Assert.Equal("legacy-secret", next.Unprotect(oldCiphertext));
    }

    /// <summary>主密钥轮换后可用新密钥重包旧 DEK，旧行仍可读。</summary>
    [Fact]
    public void Rewrap_WithRotatedKey_KeepsReadable()
    {
        var oldKey = Convert.ToBase64String(Enumerable.Repeat((byte)5, 32).ToArray());
        var newKey = Convert.ToBase64String(Enumerable.Repeat((byte)6, 32).ToArray());
        var oldProtector = Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "old",
            ["Security:Crypto:Keys:old:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:old:Key"] = oldKey
        });
        var ciphertext = oldProtector.Protect("rotate-me");
        var rotated = Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "new",
            ["Security:Crypto:Keys:old:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:old:Key"] = oldKey,
            ["Security:Crypto:Keys:new:Algorithm"] = "SM4GCM",
            ["Security:Crypto:Keys:new:Key"] = Convert.ToBase64String(Enumerable.Repeat((byte)8, 16).ToArray())
        });
        var rewrapped = rotated.Rewrap(ciphertext);
        Assert.Equal("new", rotated.Inspect(rewrapped).Kid);
        Assert.Equal("rotate-me", rotated.Unprotect(rewrapped));
    }

    /// <summary>算法迁移 Reencrypt 可将数据算法从 AES 切到 SM4。</summary>
    [Fact]
    public void Reencrypt_ChangesDataAlgorithm()
    {
        var key = Convert.ToBase64String(Enumerable.Repeat((byte)11, 32).ToArray());
        var protector = Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "aes-1",
            ["Security:Crypto:Keys:aes-1:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:aes-1:Key"] = key,
            ["Security:Crypto:ActiveDataAlgorithm"] = "SM4GCM"
        });
        var legacyStyle = Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "aes-1",
            ["Security:Crypto:Keys:aes-1:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:aes-1:Key"] = key,
            ["Security:Crypto:ActiveDataAlgorithm"] = "A256GCM"
        }).Protect("switch-alg");
        var migrated = protector.Reencrypt(legacyStyle);
        Assert.Equal("SM4GCM", protector.Inspect(migrated).DataAlgorithm);
        Assert.Equal("switch-alg", protector.Unprotect(migrated));
    }

    /// <summary>信封算法标识被篡改时必须明确失败，不得回退或抛未包装异常。</summary>
    [Fact]
    public void Unprotect_AlgorithmTamper_ThrowsExplicitInvalidOperation()
    {
        var key = Convert.ToBase64String(Enumerable.Repeat((byte)12, 32).ToArray());
        var protector = Create(new Dictionary<string, string?>
        {
            ["Security:Crypto:ActiveKeyId"] = "aes-1",
            ["Security:Crypto:Keys:aes-1:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:aes-1:Key"] = key,
            ["Security:Crypto:ActiveDataAlgorithm"] = "SM4GCM"
        });
        var ciphertext = protector.Protect("tamper-alg");
        var dataTampered = ciphertext.Replace("\"DataAlg\":\"SM4GCM\"", "\"DataAlg\":\"A256GCM\"");
        Assert.NotEqual(ciphertext, dataTampered);
        Assert.Throws<InvalidOperationException>(() => protector.Unprotect(dataTampered));
        var wrapTampered = ciphertext.Replace("\"WrapAlg\":\"A256GCM\"", "\"WrapAlg\":\"SM4GCM\"");
        Assert.NotEqual(ciphertext, wrapTampered);
        Assert.Throws<InvalidOperationException>(() => protector.Unprotect(wrapTampered));
    }

    /// <summary>密钥环 kid 不得与旧 Security:MasterKey 的保留标识 legacy 冲突。</summary>
    [Fact]
    public void Constructor_ReservedLegacyKidConflict_Throws()
    {
        var key = Convert.ToBase64String(Enumerable.Repeat((byte)13, 32).ToArray());
        var ex = Assert.Throws<InvalidOperationException>(() => Create(new Dictionary<string, string?>
        {
            ["Security:MasterKey"] = key,
            ["Security:Crypto:ActiveKeyId"] = "legacy",
            ["Security:Crypto:Keys:legacy:Algorithm"] = "A256GCM",
            ["Security:Crypto:Keys:legacy:Key"] = key
        }));
        Assert.Contains("legacy", ex.Message);
    }

    /// <summary>缺少所有主密钥时构造失败。</summary>
    [Fact]
    public void Constructor_MissingKeys_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => Create(new Dictionary<string, string?>()));
    }

    /// <summary>手写旧版 v1 AES-GCM 信封（无 kid/AAD），验证兼容读取。</summary>
    private static string BuildLegacyEnvelope(byte[] masterKey, string plaintext)
    {
        var dataKey = RandomNumberGenerator.GetBytes(32);
        var dataNonce = RandomNumberGenerator.GetBytes(12);
        var dataTag = new byte[16];
        var plain = Encoding.UTF8.GetBytes(plaintext);
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(dataKey, 16))
            aes.Encrypt(dataNonce, plain, cipher, dataTag);
        var wrapNonce = RandomNumberGenerator.GetBytes(12);
        var wrapTag = new byte[16];
        var wrapped = new byte[32];
        using (var aes = new AesGcm(masterKey, 16))
            aes.Encrypt(wrapNonce, dataKey, wrapped, wrapTag);
        return JsonSerializer.Serialize(new
        {
            V = 1,
            Alg = "A256GCM",
            Nonce = Convert.ToBase64String(dataNonce),
            Tag = Convert.ToBase64String(dataTag),
            Ciphertext = Convert.ToBase64String(cipher),
            WrappedKeyNonce = Convert.ToBase64String(wrapNonce),
            WrappedKeyTag = Convert.ToBase64String(wrapTag),
            WrappedKeyCiphertext = Convert.ToBase64String(wrapped)
        });
    }
}
