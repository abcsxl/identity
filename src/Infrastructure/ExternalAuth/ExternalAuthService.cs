using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.ExternalAuth;

/// <summary>
/// 外部登录运行时服务：读取租户场景配置、解密 Secret 并分派到对应 Provider 实现。
/// </summary>
public sealed class ExternalAuthService : IExternalAuthService
{
    private readonly IdentityDbContext _dbContext;
    private readonly IProviderScenarioRegistry _registry;
    private readonly ISecretProtector _secretProtector;
    private readonly IEnumerable<IExternalAuthProvider> _providers;

    /// <summary>构造函数。</summary>
    public ExternalAuthService(
        IdentityDbContext dbContext,
        IProviderScenarioRegistry registry,
        ISecretProtector secretProtector,
        IEnumerable<IExternalAuthProvider> providers)
    {
        _dbContext = dbContext;
        _registry = registry;
        _secretProtector = secretProtector;
        _providers = providers;
    }

    /// <inheritdoc />
    public async Task<ExternalIdentity> ExchangeCodeAsync(Guid tenantId, string scenarioKey, string code, CancellationToken cancellationToken = default)
    {
        var metadata = _registry.Find(scenarioKey);
        if (metadata is null)
            throw new ExternalAuthException(ExternalAuthError.ScenarioUnsupported, $"未知登录场景: {scenarioKey}");
        if (!metadata.IsAvailable)
            throw new ExternalAuthException(ExternalAuthError.CapabilityUnsupported, $"场景 {metadata.ScenarioDisplayName} 当前版本尚未支持。");

        var entity = await _dbContext.TenantProviderConfigs
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TenantId == tenantId && x.ScenarioKey == metadata.ScenarioKey, cancellationToken);
        if (entity is null || !entity.IsEnabled)
            throw new ExternalAuthException(ExternalAuthError.NotConfigured, $"登录场景 {metadata.ScenarioDisplayName} 未配置或未启用。");

        var provider = _providers.FirstOrDefault(x => string.Equals(x.ScenarioKey, metadata.ScenarioKey, StringComparison.OrdinalIgnoreCase));
        if (provider is null)
            throw new ExternalAuthException(ExternalAuthError.ScenarioUnsupported, $"场景 {metadata.ScenarioDisplayName} 暂无提供者实现。");

        Dictionary<string, string> publicConfig;
        try
        {
            publicConfig = JsonSerializer.Deserialize<Dictionary<string, string>>(entity.PublicConfigJson) ?? new Dictionary<string, string>();
        }
        catch (JsonException)
        {
            throw new ExternalAuthException(ExternalAuthError.InvalidConfiguration, "Provider 公开配置格式无效。");
        }

        Dictionary<string, string> secrets;
        try
        {
            var secretJson = string.IsNullOrWhiteSpace(entity.SecretConfigCiphertext)
                ? "{}"
                : _secretProtector.Unprotect(entity.SecretConfigCiphertext);
            secrets = JsonSerializer.Deserialize<Dictionary<string, string>>(secretJson) ?? new Dictionary<string, string>();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new ExternalAuthException(ExternalAuthError.InvalidConfiguration, "Provider Secret 配置无法解密。");
        }

        return await provider.ExchangeCodeAsync(new ProviderRuntimeConfig(publicConfig, secrets), code, cancellationToken);
    }
}
