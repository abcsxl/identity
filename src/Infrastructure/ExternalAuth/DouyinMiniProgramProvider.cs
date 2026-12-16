using System.Text;
using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.ExternalAuth;

/// <summary>
/// 抖音小程序身份提供者：tt.login code 调 v2/jscode2session 换 openid/unionid。
/// </summary>
public sealed class DouyinMiniProgramProvider : IExternalAuthProvider
{
    private const string Code2SessionUrl = "https://developer.toutiao.com/api/apps/v2/jscode2session";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<DouyinMiniProgramProvider> _logger;

    /// <summary>构造函数。</summary>
    public DouyinMiniProgramProvider(IHttpClientFactory httpClientFactory, ILogger<DouyinMiniProgramProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public string ScenarioKey => "douyin-miniprogram";

    /// <inheritdoc />
    public async Task<ExternalIdentity> ExchangeCodeAsync(ProviderRuntimeConfig config, string code, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "抖音登录凭证不能为空。");

        var appId = config.GetRequiredPublic("appId");
        var appSecret = config.GetRequiredSecret("appSecret");
        var client = _httpClientFactory.CreateClient(WeChatMiniProgramProvider.HttpClientName);
        var requestJson = JsonSerializer.Serialize(new
        {
            appid = appId,
            secret = appSecret,
            code
        });
        using var response = await client.PostAsync(Code2SessionUrl, new StringContent(requestJson, Encoding.UTF8, "application/json"), cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("抖音 jscode2session 请求失败: Status={Status}", (int)response.StatusCode);
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "抖音登录服务暂时不可用。");
        }

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        var root = document.RootElement;
        var errorNumber = root.TryGetProperty("err_no", out var en) && en.ValueKind == JsonValueKind.Number ? en.GetInt32() : -1;
        if (errorNumber != 0)
        {
            var errorTips = root.TryGetProperty("err_tips", out var et) ? et.GetString() : null;
            _logger.LogWarning("抖音 jscode2session 返回错误: ErrNo={ErrNo}, ErrTips={ErrTips}", errorNumber, errorTips);
            throw new ExternalAuthException(ExternalAuthError.InvalidCode, "抖音登录凭证无效或已过期。");
        }

        if (!root.TryGetProperty("data", out var data) ||
            !data.TryGetProperty("openid", out var openIdProperty) ||
            string.IsNullOrWhiteSpace(openIdProperty.GetString()))
        {
            _logger.LogWarning("抖音 jscode2session 响应缺少 openid");
            throw new ExternalAuthException(ExternalAuthError.UpstreamError, "抖音登录响应格式异常。");
        }

        var unionId = data.TryGetProperty("unionid", out var ui) ? ui.GetString() : null;
        return new ExternalIdentity(openIdProperty.GetString()!, string.IsNullOrWhiteSpace(unionId) ? null : unionId);
    }
}
