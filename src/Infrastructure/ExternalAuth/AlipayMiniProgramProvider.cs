using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.ExternalAuth;

/// <summary>
/// 支付宝小程序身份提供者：my.getAuthCode 返回的 authCode 调 alipay.system.oauth.token 换 open_id/user_id。
/// </summary>
public sealed class AlipayMiniProgramProvider : IExternalAuthProvider
{
    private const string DefaultGatewayUrl = "https://openapi.alipay.com/gateway.do";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<AlipayMiniProgramProvider> _logger;

    /// <summary>构造函数。</summary>
    public AlipayMiniProgramProvider(IHttpClientFactory httpClientFactory, ILogger<AlipayMiniProgramProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public string ScenarioKey => "alipay-miniprogram";

    /// <inheritdoc />
    public async Task<ExternalIdentity> ExchangeCodeAsync(ProviderRuntimeConfig config, string code, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "支付宝登录凭证不能为空。");

        var appId = config.GetRequiredPublic("appId");
        var privateKey = config.GetRequiredSecret("appPrivateKey");
        var gateway = config.GetPublic("gatewayUrl");
        if (string.IsNullOrWhiteSpace(gateway))
            gateway = DefaultGatewayUrl;

        var parameters = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["app_id"] = appId,
            ["method"] = "alipay.system.oauth.token",
            ["format"] = "JSON",
            ["charset"] = "utf-8",
            ["sign_type"] = "RSA2",
            ["timestamp"] = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"),
            ["version"] = "1.0",
            ["grant_type"] = "authorization_code",
            ["code"] = code
        };

        var signContent = string.Join("&", parameters.Select(kv => $"{kv.Key}={kv.Value}"));
        parameters["sign"] = SignRsa2(signContent, privateKey);

        var client = _httpClientFactory.CreateClient(WeChatMiniProgramProvider.HttpClientName);
        using var response = await client.PostAsync(gateway, new FormUrlEncodedContent(parameters), cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("支付宝 oauth.token 请求失败: Status={Status}", (int)response.StatusCode);
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "支付宝登录服务暂时不可用。");
        }

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var root = document.RootElement;
        if (root.TryGetProperty("error_response", out var errorResponse))
        {
            var errorCode = errorResponse.TryGetProperty("code", out var codeElement) ? codeElement.GetString() : null;
            var errorMessage = errorResponse.TryGetProperty("msg", out var msgElement) ? msgElement.GetString() : null;
            _logger.LogWarning("支付宝 oauth.token 返回错误: Code={Code}, Msg={Msg}", errorCode, errorMessage);
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "支付宝登录凭证无效或已过期。");
        }

        if (!root.TryGetProperty("alipay_system_oauth_token_response", out var tokenResponse))
        {
            _logger.LogWarning("支付宝 oauth.token 响应格式异常");
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "支付宝登录响应格式异常。");
        }

        var openId = tokenResponse.TryGetProperty("open_id", out var openIdElement) ? openIdElement.GetString() : null;
        if (string.IsNullOrWhiteSpace(openId))
            openId = tokenResponse.TryGetProperty("user_id", out var userIdElement) ? userIdElement.GetString() : null;
        if (string.IsNullOrWhiteSpace(openId))
        {
            _logger.LogWarning("支付宝 oauth.token 响应缺少 open_id/user_id");
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "支付宝登录响应缺少身份标识。");
        }

        return new ExternalIdentity(openId, null);
    }

    /// <summary>使用应用私钥执行 RSA2（SHA256WithRSA）签名并返回 Base64 字符串。</summary>
    private static string SignRsa2(string content, string privateKeyText)
    {
        using var rsa = RSA.Create();
        try
        {
            var normalized = privateKeyText.Trim();
            if (normalized.Contains("-----BEGIN", StringComparison.Ordinal))
            {
                rsa.ImportFromPem(normalized);
            }
            else
            {
                var keyBytes = Convert.FromBase64String(normalized.Replace("\r", string.Empty).Replace("\n", string.Empty));
                try
                {
                    rsa.ImportPkcs8PrivateKey(keyBytes, out _);
                }
                catch (CryptographicException)
                {
                    rsa.ImportRSAPrivateKey(keyBytes, out _);
                }
            }
            var signature = rsa.SignData(Encoding.UTF8.GetBytes(content), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return Convert.ToBase64String(signature);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            throw new ExternalAuthException(ExternalAuthError.InvalidConfiguration, "支付宝应用私钥格式无效。");
        }
    }
}
