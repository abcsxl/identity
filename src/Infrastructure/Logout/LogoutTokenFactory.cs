using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace abcsxl.identity.Infrastructure.Logout;

/// <summary>
/// OIDC Back-Channel Logout 令牌（logout token）生成：
/// 使用租户签名证书按 RS256 手动签名，不额外引入 JWT 依赖。
/// </summary>
public static class LogoutTokenFactory
{
    /// <summary>back-channel logout 事件声明。</summary>
    public const string LogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    /// <summary>生成并签名 logout token。</summary>
    public static string Create(string issuer, string clientId, Guid userId, X509Certificate2 certificate, DateTimeOffset? issuedAt = null)
    {
        var keyId = new X509SecurityKey(certificate).KeyId;
        var header = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["kid"] = keyId
        }));
        var payload = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["iss"] = issuer,
            ["sub"] = userId.ToString(),
            ["aud"] = clientId,
            ["iat"] = (issuedAt ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["events"] = new Dictionary<string, object> { [LogoutEvent] = new Dictionary<string, object>() }
        }));
        var signingInput = $"{header}.{payload}";
        using var rsa = certificate.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("签名证书缺少 RSA 私钥。");
        var signature = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signingInput}.{Base64Url(signature)}";
    }

    /// <summary>Base64url 编码（无填充）。</summary>
    public static string Base64Url(byte[] data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
