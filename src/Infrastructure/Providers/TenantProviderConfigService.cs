using System.Text.Json;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Providers;

/// <summary>
/// 租户 Provider 场景配置服务实现：字段校验、Secret 信封加密、空 Secret 保持与配置测试。
/// </summary>
public sealed class TenantProviderConfigService : IProviderConfigService
{
    private readonly IdentityDbContext _dbContext;
    private readonly IProviderScenarioRegistry _registry;
    private readonly ISecretProtector _secretProtector;
    private readonly ILogger<TenantProviderConfigService> _logger;

    /// <summary>构造函数。</summary>
    public TenantProviderConfigService(
        IdentityDbContext dbContext,
        IProviderScenarioRegistry registry,
        ISecretProtector secretProtector,
        ILogger<TenantProviderConfigService> logger)
    {
        _dbContext = dbContext;
        _registry = registry;
        _secretProtector = secretProtector;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ProviderConfigSummary>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var configs = await _dbContext.TenantProviderConfigs
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId)
            .ToListAsync(cancellationToken);
        var byScenario = configs.ToDictionary(x => x.ScenarioKey, StringComparer.OrdinalIgnoreCase);

        var result = new List<ProviderConfigSummary>();
        foreach (var metadata in _registry.GetAll())
        {
            byScenario.TryGetValue(metadata.ScenarioKey, out var entity);
            result.Add(ToSummary(metadata, entity));
        }
        return result;
    }

    /// <inheritdoc />
    public async Task<ProviderConfigSummary?> GetAsync(Guid tenantId, string scenarioKey, CancellationToken cancellationToken = default)
    {
        var metadata = _registry.Find(scenarioKey);
        if (metadata is null)
            return null;

        var entity = await _dbContext.TenantProviderConfigs
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TenantId == tenantId && x.ScenarioKey == metadata.ScenarioKey, cancellationToken);
        return ToSummary(metadata, entity);
    }

    /// <inheritdoc />
    public async Task<ProviderConfigOperationResult> SaveAsync(Guid tenantId, string scenarioKey, ProviderConfigSaveRequest request, CancellationToken cancellationToken = default)
    {
        var metadata = _registry.Find(scenarioKey);
        if (metadata is null)
            return Failure($"未知场景: {scenarioKey}");
        if (!metadata.IsAvailable)
            return Failure($"场景 {metadata.ScenarioDisplayName} 当前版本尚未支持。");

        var tenantExists = await _dbContext.Tenants.AnyAsync(x => x.Id == tenantId, cancellationToken);
        if (!tenantExists)
            return Failure("租户不存在。");

        var entity = await _dbContext.TenantProviderConfigs
            .FirstOrDefaultAsync(x => x.TenantId == tenantId && x.ScenarioKey == metadata.ScenarioKey, cancellationToken);

        var errors = new List<string>();
        var publicFields = metadata.ConfigFields.Where(x => !x.IsSecret).ToList();
        var secretFields = metadata.ConfigFields.Where(x => x.IsSecret).ToList();

        var publicConfig = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var field in publicFields)
        {
            var raw = request.PublicConfig.TryGetValue(field.Key, out var value) ? value?.Trim() : null;
            if (field.IsRequired && string.IsNullOrWhiteSpace(raw))
                errors.Add($"公开配置字段 {field.DisplayName} 不能为空。");
            if (!string.IsNullOrWhiteSpace(raw))
                publicConfig[field.Key] = raw;
        }

        var existingSecrets = entity is null ? new Dictionary<string, string>() : ReadSecretDictionary(entity.SecretConfigCiphertext, errors);
        var clearFields = (request.ClearSecretFields ?? new List<string>())
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var mergedSecrets = new Dictionary<string, string>(existingSecrets, StringComparer.Ordinal);
        foreach (var field in secretFields)
        {
            if (request.SecretConfig.TryGetValue(field.Key, out var newValue) && !string.IsNullOrWhiteSpace(newValue))
            {
                mergedSecrets[field.Key] = newValue.Trim();
                clearFields.Remove(field.Key);
            }
            if (clearFields.Contains(field.Key))
                mergedSecrets.Remove(field.Key);

            if (field.IsRequired && (!mergedSecrets.TryGetValue(field.Key, out var currentSecret) || string.IsNullOrWhiteSpace(currentSecret)))
                errors.Add($"Secret 字段 {field.DisplayName} 不能为空。");
        }

        if (!ValidateSubjectType(metadata, request.SubjectType))
            errors.Add("所选主体类型不在该场景允许的主体范围内。");

        if (errors.Count > 0)
            return new ProviderConfigOperationResult { Success = false, Message = "配置校验失败。", Errors = errors };

        var publicJson = JsonSerializer.Serialize(publicConfig);
        string? secretCiphertext = null;
        if (mergedSecrets.Count > 0)
        {
            var secretJson = JsonSerializer.Serialize(mergedSecrets);
            secretCiphertext = _secretProtector.Protect(secretJson);
        }

        if (entity is null)
        {
            entity = TenantProviderConfig.Create(tenantId, metadata.ProviderKey, metadata.ScenarioKey);
            entity.Update(request.IsEnabled, request.SubjectType, publicJson, secretCiphertext);
            _dbContext.TenantProviderConfigs.Add(entity);
        }
        else
        {
            entity.Update(request.IsEnabled, request.SubjectType, publicJson, secretCiphertext);
        }

        await _dbContext.SaveChangesAsync(cancellationToken);
        _logger.LogInformation("保存租户 Provider 配置: TenantId={TenantId}, Scenario={Scenario}, Enabled={Enabled}, SubjectType={SubjectType}",
            tenantId, metadata.ScenarioKey, request.IsEnabled, request.SubjectType);

        return new ProviderConfigOperationResult
        {
            Success = true,
            Message = "配置已保存。",
            Config = ToSummary(metadata, entity)
        };
    }

    /// <inheritdoc />
    public async Task<ProviderConfigOperationResult> TestAsync(Guid tenantId, string scenarioKey, CancellationToken cancellationToken = default)
    {
        var metadata = _registry.Find(scenarioKey);
        if (metadata is null)
            return Failure($"未知场景: {scenarioKey}");

        var entity = await _dbContext.TenantProviderConfigs
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TenantId == tenantId && x.ScenarioKey == metadata.ScenarioKey, cancellationToken);
        if (entity is null)
            return Failure("尚未保存该场景配置。");

        var errors = new List<string>();
        var publicConfig = ReadPublicDictionary(entity.PublicConfigJson, errors);
        var secrets = ReadSecretDictionary(entity.SecretConfigCiphertext, errors);
        foreach (var field in metadata.ConfigFields)
        {
            var source = field.IsSecret ? secrets : publicConfig;
            if (field.IsRequired && (!source.TryGetValue(field.Key, out var value) || string.IsNullOrWhiteSpace(value)))
                errors.Add($"缺少必填字段: {field.DisplayName}");
        }
        if (!ValidateSubjectType(metadata, entity.SubjectType))
            errors.Add("当前主体类型不在该场景允许的主体范围内。");

        if (errors.Count > 0)
            return new ProviderConfigOperationResult { Success = false, Message = "配置检查未通过。", Errors = errors };

        return new ProviderConfigOperationResult
        {
            Success = true,
            Message = "配置字段与密钥解密检查通过（当前未发起外部平台网络调用）。",
            Config = ToSummary(metadata, entity)
        };
    }

    /// <summary>校验主体类型是否允许；能力矩阵若全为支持则个人/企业均可。</summary>
    private static bool ValidateSubjectType(ProviderScenarioMetadata metadata, SubjectType subjectType)
    {
        if (!Enum.IsDefined(subjectType))
            return false;
        if (metadata.Capabilities.Count == 0)
            return true;
        return metadata.Capabilities
            .SelectMany(x => x.SupportedSubjectTypes)
            .Distinct()
            .Contains(subjectType);
    }

    /// <summary>读取公开配置 JSON 字典。</summary>
    private static Dictionary<string, string> ReadPublicDictionary(string json, List<string> errors)
    {
        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>();
        }
        catch (JsonException)
        {
            errors.Add("公开配置 JSON 格式无效。");
            return new Dictionary<string, string>();
        }
    }

    /// <summary>解密并读取 Secret 配置字典。</summary>
    private Dictionary<string, string> ReadSecretDictionary(string? ciphertext, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(ciphertext))
            return new Dictionary<string, string>();

        try
        {
            var json = _secretProtector.Unprotect(ciphertext);
            return JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>();
        }
        catch (Exception ex) when (ex is InvalidOperationException or JsonException)
        {
            errors.Add("Secret 配置无法解密或格式无效。");
            return new Dictionary<string, string>();
        }
    }

    /// <summary>把实体转换为摘要，Secret 只输出是否已配置。</summary>
    private ProviderConfigSummary ToSummary(ProviderScenarioMetadata metadata, TenantProviderConfig? entity)
    {
        var publicConfig = new Dictionary<string, string>();
        var secretConfigured = new Dictionary<string, bool>();
        var secrets = new Dictionary<string, string>();
        if (entity is not null)
        {
            var ignored = new List<string>();
            publicConfig = ReadPublicDictionary(entity.PublicConfigJson, ignored);
            secrets = ReadSecretDictionary(entity.SecretConfigCiphertext, ignored);
        }

        foreach (var field in metadata.ConfigFields.Where(x => !x.IsSecret))
        {
            publicConfig.TryAdd(field.Key, string.Empty);
        }
        foreach (var field in metadata.ConfigFields.Where(x => x.IsSecret))
        {
            secretConfigured[field.Key] = secrets.TryGetValue(field.Key, out var value) && !string.IsNullOrWhiteSpace(value);
        }

        return new ProviderConfigSummary
        {
            ScenarioKey = metadata.ScenarioKey,
            ProviderKey = metadata.ProviderKey,
            ScenarioDisplayName = metadata.ScenarioDisplayName,
            IsConfigured = entity is not null,
            IsEnabled = entity?.IsEnabled ?? false,
            SubjectType = entity?.SubjectType ?? SubjectType.Personal,
            PublicConfig = publicConfig,
            SecretConfigured = secretConfigured
        };
    }

    /// <summary>构造失败结果。</summary>
    private static ProviderConfigOperationResult Failure(string message) => new() { Success = false, Message = message };
}
