using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using abcsxl.identity.Infrastructure.Logout;
using Xunit;

namespace Identity.Tests;

/// <summary>OIDC back-channel logout 令牌生成。</summary>
public class LogoutTokenFactoryTests
{
    private static byte[] Decode(string value)
    {
        var text = value.Replace('-', '+').Replace('_', '/');
        text = text.PadRight(text.Length + (4 - text.Length % 4) % 4, '=');
        return Convert.FromBase64String(text);
    }

    /// <summary>令牌包含标准声明、事件声明并用租户证书签名。</summary>
    [Fact]
    public void Create_ProducesSignedLogoutToken()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=identity-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var userId = Guid.NewGuid();
        const string issuer = "https://auth.example.com/tenants/demo";
        const string clientId = "demo-client";

        var token = LogoutTokenFactory.Create(issuer, clientId, userId, certificate, DateTimeOffset.FromUnixTimeSeconds(1700000000));
        var parts = token.Split('.');
        Assert.Equal(3, parts.Length);

        using var payload = JsonDocument.Parse(Decode(parts[1]));
        Assert.Equal(issuer, payload.RootElement.GetProperty("iss").GetString());
        Assert.Equal(userId.ToString(), payload.RootElement.GetProperty("sub").GetString());
        Assert.Equal(clientId, payload.RootElement.GetProperty("aud").GetString());
        Assert.Equal(1700000000, payload.RootElement.GetProperty("iat").GetInt64());
        Assert.True(payload.RootElement.GetProperty("events").TryGetProperty(LogoutTokenFactory.LogoutEvent, out _));

        using var publicKey = certificate.GetRSAPublicKey();
        Assert.True(publicKey!.VerifyData(
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
            Decode(parts[2]),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1));
    }
}
