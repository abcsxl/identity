using System.Text;
using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace abcsxl.identity.Infrastructure.Sms;

/// <summary>
/// 按租户短信 Provider 配置路由的发送器。
/// 优先使用租户已启用的 sms-code 场景配置；未配置时回退 DevMode 固定码行为（不真实发送）。
/// </summary>
public sealed class TenantRoutingSmsSender : ISmsSender
{
    /// <summary>HTTP 网关发送使用的命名 HttpClient。</summary>
    public const string HttpClientName = "sms-gateway";

    private readonly IdentityDbContext _dbContext;
    private readonly ISecretProtector _secretProtector;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SmsOptions _options;
    private readonly ILogger<TenantRoutingSmsSender> _logger;

    /// <summary>构造函数。</summary>
    public TenantRoutingSmsSender(
        IdentityDbContext dbContext,
        ISecretProtector secretProtector,
        IHttpClientFactory httpClientFactory,
        IOptions<SmsOptions> options,
        ILogger<TenantRoutingSmsSender> logger)
    {
        _dbContext = dbContext;
        _secretProtector = secretProtector;
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task SendAsync(Guid tenantId, string phoneNumber, string code, SmsPurpose purpose, CancellationToken cancellationToken = default)
    {
        var config = await _dbContext.TenantProviderConfigs
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TenantId == tenantId && x.ScenarioKey == "sms-code", cancellationToken);

        if (config is null || !config.IsEnabled)
        {
            await SendDevFallbackAsync(tenantId, phoneNumber, purpose, "租户未配置或未启用短信通道", cancellationToken);
            return;
        }

        var publicConfig = ReadPublicConfig(config.PublicConfigJson);
        var secrets = ReadSecrets(config.SecretConfigCiphertext);
        var providerType = GetValue(publicConfig, "providerType")?.Trim().ToLowerInvariant();

        switch (providerType)
        {
            case "log":
                _logger.LogInformation("短信通道(log)已受理（未真实发送）: TenantId={TenantId}, Phone={MaskedPhone}, Purpose={Purpose}", tenantId, MaskPhone(phoneNumber), purpose);
                return;
            case "http_json":
                await SendHttpJsonAsync(tenantId, phoneNumber, code, purpose, publicConfig, secrets, cancellationToken);
                return;
            case "dev":
                await SendDevFallbackAsync(tenantId, phoneNumber, purpose, "短信通道配置为 dev", cancellationToken);
                return;
            default:
                throw new InvalidOperationException($"短信通道 providerType 无效或未配置: {providerType ?? "(空)"}。请在租户 Provider 配置中设置 providerType（log/http_json/dev）。");
        }
    }

    /// <summary>开发模式兜底：不真实发送；非开发模式拒绝。</summary>
    private Task SendDevFallbackAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, string reason, CancellationToken cancellationToken)
    {
        if (!_options.DevMode)
            throw new InvalidOperationException("当前未配置生产短信通道，请在租户 Provider 配置中启用 sms-code 短信通道后再发送验证码。");

        _logger.LogInformation("开发模式短信发送（未真实发送，{Reason}）: TenantId={TenantId}, Phone={MaskedPhone}, Purpose={Purpose}", reason, tenantId, MaskPhone(phoneNumber), purpose);
        return Task.CompletedTask;
    }

    /// <summary>通过通用 HTTP JSON 网关发送短信。模板支持 {{phone}} {{code}} {{purpose}}。</summary>
    private async Task SendHttpJsonAsync(
        Guid tenantId,
        string phoneNumber,
        string code,
        SmsPurpose purpose,
        Dictionary<string, string> publicConfig,
        Dictionary<string, string> secrets,
        CancellationToken cancellationToken)
    {
        var url = GetValue(publicConfig, "httpUrl");
        if (string.IsNullOrWhiteSpace(url))
            throw new InvalidOperationException("短信通道 http_json 缺少 httpUrl 配置。");

        var method = (GetValue(publicConfig, "httpMethod") ?? "POST").Trim().ToUpperInvariant();
        var template = GetValue(publicConfig, "httpBodyTemplate");
        var bodyJson = string.IsNullOrWhiteSpace(template)
            ? JsonSerializer.Serialize(new { phone = phoneNumber, code, purpose = purpose.ToString() })
            : ReplaceTokens(template, phoneNumber, code, purpose);

        using var request = new HttpRequestMessage(new HttpMethod(method), url);
        request.Content = new StringContent(bodyJson, Encoding.UTF8, "application/json");

        var authHeader = GetValue(secrets, "httpAuthHeader");
        if (!string.IsNullOrWhiteSpace(authHeader))
            request.Headers.TryAddWithoutValidation("Authorization", authHeader);

        var extraHeadersJson = GetValue(secrets, "httpHeadersJson");
        if (!string.IsNullOrWhiteSpace(extraHeadersJson))
        {
            Dictionary<string, string> headers;
            try
            {
                headers = JsonSerializer.Deserialize<Dictionary<string, string>>(extraHeadersJson) ?? new Dictionary<string, string>();
            }
            catch (JsonException)
            {
                throw new InvalidOperationException("短信通道 httpHeadersJson 配置不是有效的 JSON 对象，请重新保存配置。");
            }

            foreach (var (key, value) in headers)
            {
                if (string.Equals(key, "Authorization", StringComparison.OrdinalIgnoreCase))
                    continue;
                request.Headers.TryAddWithoutValidation(key, value);
            }
        }

        var client = _httpClientFactory.CreateClient(HttpClientName);
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, cancellationToken);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger.LogWarning(ex, "短信网关调用失败: TenantId={TenantId}, Purpose={Purpose}", tenantId, purpose);
            throw new InvalidOperationException("短信网关调用失败，请稍后重试。");
        }

        var responseBody = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("短信网关返回失败状态: TenantId={TenantId}, Status={Status}, BodyLength={Length}", tenantId, (int)response.StatusCode, responseBody?.Length ?? 0);
            throw new InvalidOperationException($"短信网关返回失败状态 {(int)response.StatusCode}。");
        }

        _logger.LogInformation("短信网关发送成功: TenantId={TenantId}, Phone={MaskedPhone}, Purpose={Purpose}", tenantId, MaskPhone(phoneNumber), purpose);
    }

    private static string ReplaceTokens(string template, string phone, string code, SmsPurpose purpose)
    {
        return template
            .Replace("{{phone}}", phone)
            .Replace("{{code}}", code)
            .Replace("{{purpose}}", purpose.ToString());
    }

    private static Dictionary<string, string> ReadPublicConfig(string json)
    {
        try { return JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>(); }
        catch (JsonException) { return new Dictionary<string, string>(); }
    }

    private Dictionary<string, string> ReadSecrets(string? ciphertext)
    {
        if (string.IsNullOrWhiteSpace(ciphertext)) return new Dictionary<string, string>();
        try
        {
            var json = _secretProtector.Unprotect(ciphertext);
            return JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>();
        }
        catch
        {
            throw new InvalidOperationException("短信通道密钥配置无法解密，请重新保存配置。");
        }
    }

    private static string? GetValue(Dictionary<string, string> dict, string key)
        => dict.TryGetValue(key, out var value) ? value : null;

    private static string MaskPhone(string phoneNumber)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber) || phoneNumber.Length <= 4) return "****";
        return "****" + phoneNumber[^4..];
    }
}
