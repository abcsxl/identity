using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// 场景配置摘要（API 返回，不包含 Secret 明文）。
/// </summary>
public sealed class ProviderConfigSummary
{
    /// <summary>场景标识。</summary>
    public required string ScenarioKey { get; init; }

    /// <summary>Provider 平台标识。</summary>
    public required string ProviderKey { get; init; }

    /// <summary>场景展示名。</summary>
    public required string ScenarioDisplayName { get; init; }

    /// <summary>是否已有配置记录。</summary>
    public bool IsConfigured { get; init; }

    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; init; }

    /// <summary>主体类型。</summary>
    public SubjectType SubjectType { get; init; } = SubjectType.Personal;

    /// <summary>公开配置（键值）。</summary>
    public IReadOnlyDictionary<string, string> PublicConfig { get; init; } = new Dictionary<string, string>();

    /// <summary>Secret 字段配置状态：键为字段名，值为是否已配置（已配置显示掩码）。</summary>
    public IReadOnlyDictionary<string, bool> SecretConfigured { get; init; } = new Dictionary<string, bool>();
}

/// <summary>
/// 保存场景配置请求。
/// </summary>
public sealed class ProviderConfigSaveRequest
{
    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; set; }

    /// <summary>主体类型。</summary>
    public SubjectType SubjectType { get; set; } = SubjectType.Personal;

    /// <summary>公开配置字段值。</summary>
    public Dictionary<string, string?> PublicConfig { get; set; } = new();

    /// <summary>Secret 字段更新值；空值表示沿用已有配置。</summary>
    public Dictionary<string, string?> SecretConfig { get; set; } = new();

    /// <summary>需要显式清除的 Secret 字段列表。</summary>
    public List<string>? ClearSecretFields { get; set; }
}

/// <summary>
/// 场景配置保存/测试结果。
/// </summary>
public sealed class ProviderConfigOperationResult
{
    /// <summary>是否成功。</summary>
    public bool Success { get; init; }

    /// <summary>提示消息。</summary>
    public string Message { get; init; } = string.Empty;

    /// <summary>校验错误列表。</summary>
    public IReadOnlyList<string> Errors { get; init; } = Array.Empty<string>();

    /// <summary>操作后的配置摘要。</summary>
    public ProviderConfigSummary? Config { get; init; }
}

/// <summary>
/// 租户 Provider 场景配置服务。
/// </summary>
public interface IProviderConfigService
{
    /// <summary>获取租户全部场景的配置摘要（含未保存的默认摘要）。</summary>
    Task<IReadOnlyList<ProviderConfigSummary>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>按场景获取配置摘要，场景不存在返回 null。</summary>
    Task<ProviderConfigSummary?> GetAsync(Guid tenantId, string scenarioKey, CancellationToken cancellationToken = default);

    /// <summary>保存场景配置（公开字段校验、Secret 信封加密、空 Secret 保持）。</summary>
    Task<ProviderConfigOperationResult> SaveAsync(Guid tenantId, string scenarioKey, ProviderConfigSaveRequest request, CancellationToken cancellationToken = default);

    /// <summary>校验场景配置完整性与 Secret 可解密性（不做外部平台网络调用）。</summary>
    Task<ProviderConfigOperationResult> TestAsync(Guid tenantId, string scenarioKey, CancellationToken cancellationToken = default);
}
