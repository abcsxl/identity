using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Providers;

/// <summary>
/// 登录能力查询服务实现：必需方式遵循登录方式开关，可选场景要求已启用且必填公开/密钥字段齐全。
/// </summary>
public sealed class LoginCapabilityService : ILoginCapabilityService
{
    /// <summary>必需的微信小程序社交场景。</summary>
    public const string WechatScenario = "wechat-miniprogram";

    private static readonly string[] OptionalScenarios = ["oneclick-login", "douyin-miniprogram", "alipay-miniprogram"];

    private readonly IdentityDbContext _dbContext;
    private readonly IProviderScenarioRegistry _registry;
    private readonly ITenantSettingsService _settingsService;
    private readonly ISecretProtector _secretProtector;
    private readonly ILogger<LoginCapabilityService> _logger;

    /// <summary>构造函数。</summary>
    public LoginCapabilityService(
        IdentityDbContext dbContext,
        IProviderScenarioRegistry registry,
        ITenantSettingsService settingsService,
        ISecretProtector secretProtector,
        ILogger<LoginCapabilityService> logger)
    {
        _dbContext = dbContext;
        _registry = registry;
        _settingsService = settingsService;
        _secretProtector = secretProtector;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<LoginCapabilities> GetAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var authSettings = await _settingsService.GetNamespaceAsync(tenantId, "auth", cancellationToken);
        var allowed = authSettings.TryGetValue("allowedLoginMethods", out var raw)
            ? raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "password", "sms", "social" };
        var password = allowed.Contains("password");
        var sms = allowed.Contains("sms");
        var social = allowed.Contains("social");

        var scenarios = new Dictionary<string, bool>(StringComparer.Ordinal)
        {
            [WechatScenario] = social
        };

        var configs = await _dbContext.TenantProviderConfigs
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId)
            .ToListAsync(cancellationToken);
        var byScenario = configs.ToDictionary(x => x.ScenarioKey, StringComparer.OrdinalIgnoreCase);

        foreach (var scenarioKey in OptionalScenarios)
        {
            var metadata = _registry.Find(scenarioKey);
            var available = social
                && metadata is { IsAvailable: true }
                && byScenario.TryGetValue(metadata.ScenarioKey, out var entity)
                && entity.IsEnabled
                && IsComplete(metadata, entity);
            scenarios[metadata?.ScenarioKey ?? scenarioKey] = available;
        }

        return new LoginCapabilities
        {
            Password = password,
            Sms = sms,
            Social = social,
            Scenarios = scenarios
        };
    }

    /// <summary>检查必填公开字段与必填密钥字段是否齐全，不返回也不记录字段值。</summary>
    private bool IsComplete(ProviderScenarioMetadata metadata, Domain.Entities.TenantProviderConfig entity)
    {
        try
        {
            var publicConfig = JsonSerializer.Deserialize<Dictionary<string, string>>(entity.PublicConfigJson)
                ?? new Dictionary<string, string>();
            var secrets = string.IsNullOrWhiteSpace(entity.SecretConfigCiphertext)
                ? new Dictionary<string, string>()
                : JsonSerializer.Deserialize<Dictionary<string, string>>(_secretProtector.Unprotect(entity.SecretConfigCiphertext))
                    ?? new Dictionary<string, string>();

            foreach (var field in metadata.ConfigFields.Where(x => x.IsRequired))
            {
                var source = field.IsSecret ? secrets : publicConfig;
                if (!source.TryGetValue(field.Key, out var value) || string.IsNullOrWhiteSpace(value))
                    return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            _logger.LogWarning("评估登录场景配置失败: Scenario={Scenario}, Error={Error}", metadata.ScenarioKey, ex.Message);
            return false;
        }
    }
}
