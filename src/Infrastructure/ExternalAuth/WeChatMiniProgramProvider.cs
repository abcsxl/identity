using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.ExternalAuth;

/// <summary>
/// 微信小程序身份提供者：wx.login code 调 jscode2session 换 openid/unionid。
/// </summary>
public sealed class WeChatMiniProgramProvider : IExternalAuthProvider
{
    /// <summary>HTTP 客户端名称。</summary>
    public const string HttpClientName = "ExternalAuth";

    private const string Code2SessionUrl = "https://api.weixin.qq.com/sns/jscode2session";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<WeChatMiniProgramProvider> _logger;

    /// <summary>构造函数。</summary>
    public WeChatMiniProgramProvider(IHttpClientFactory httpClientFactory, ILogger<WeChatMiniProgramProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public string ScenarioKey => "wechat-miniprogram";

    /// <inheritdoc />
    public async Task<ExternalIdentity> ExchangeCodeAsync(ProviderRuntimeConfig config, string code, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "微信登录凭证不能为空。");

        var appId = config.GetRequiredPublic("appId");
        var appSecret = config.GetRequiredSecret("appSecret");
        var url = $"{Code2SessionUrl}?appid={Uri.EscapeDataString(appId)}&secret={Uri.EscapeDataString(appSecret)}&js_code={Uri.EscapeDataString(code)}&grant_type=authorization_code";

        var client = _httpClientFactory.CreateClient(HttpClientName);
        using var response = await client.GetAsync(url, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("微信 jscode2session 请求失败: Status={Status}", (int)response.StatusCode);
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "微信登录服务暂时不可用。");
        }

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var root = document.RootElement;
        var errorCode = root.TryGetProperty("errcode", out var ec) && ec.ValueKind == JsonValueKind.Number ? ec.GetInt32() : 0;
        var openId = root.TryGetProperty("openid", out var oi) ? oi.GetString() : null;
        if (errorCode != 0 || string.IsNullOrWhiteSpace(openId))
        {
            var errorMessage = root.TryGetProperty("errmsg", out var em) ? em.GetString() : null;
            _logger.LogWarning("微信 jscode2session 返回错误: ErrCode={ErrCode}, ErrMsg={ErrMsg}", errorCode, errorMessage);
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "微信登录凭证无效或已过期。");
        }

        var unionId = root.TryGetProperty("unionid", out var ui) ? ui.GetString() : null;
        return new ExternalIdentity(openId, string.IsNullOrWhiteSpace(unionId) ? null : unionId);
    }
}
