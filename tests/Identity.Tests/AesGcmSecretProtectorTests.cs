using abcsxl.identity.Infrastructure.Security;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Identity.Tests;

/// <summary>Secret 信封加密。</summary>
public class AesGcmSecretProtectorTests
{
    private static AesGcmSecretProtector Create(byte fill)
    {
        var key = Convert.ToBase64String(Enumerable.Repeat(fill, 32).ToArray());
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Security:MasterKey"] = key })
            .Build();
        return new AesGcmSecretProtector(configuration);
    }

    /// <summary>加密后可解密，密文与明文不同且每次随机。</summary>
    [Fact]
    public void Protect_RoundTrips_AndIsRandomized()
    {
        var protector = Create(7);
        var plaintext = "app-secret-value";
        var first = protector.Protect(plaintext);
        var second = protector.Protect(plaintext);

        Assert.NotEqual(plaintext, first);
        Assert.NotEqual(first, second);
        Assert.Equal(plaintext, protector.Unprotect(first));
        Assert.Equal(plaintext, protector.Unprotect(second));
    }

    /// <summary>不同主密钥无法解密。</summary>
    [Fact]
    public void Unprotect_WithDifferentKey_Throws()
    {
        var ciphertext = Create(7).Protect("secret");
        Assert.ThrowsAny<Exception>(() => Create(8).Unprotect(ciphertext));
    }

    /// <summary>缺少主密钥时构造失败。</summary>
    [Fact]
    public void Constructor_MissingMasterKey_Throws()
    {
        var configuration = new ConfigurationBuilder().Build();
        Assert.Throws<InvalidOperationException>(() => new AesGcmSecretProtector(configuration));
    }
}
