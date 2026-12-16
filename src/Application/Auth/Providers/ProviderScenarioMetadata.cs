using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// Provider 场景元数据：描述平台、场景、主体能力矩阵与配置字段 schema。
/// </summary>
public sealed class ProviderScenarioMetadata
{
    /// <summary>Provider 平台标识。</summary>
    public required string ProviderKey { get; init; }

    /// <summary>Provider 平台展示名。</summary>
    public required string ProviderDisplayName { get; init; }

    /// <summary>场景标识（路由与登录参数使用）。</summary>
    public required string ScenarioKey { get; init; }

    /// <summary>场景展示名。</summary>
    public required string ScenarioDisplayName { get; init; }

    /// <summary>该场景的说明。</summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>当前版本是否已实现该场景。</summary>
    public bool IsAvailable { get; init; }

    /// <summary>配置字段定义（公开与 Secret）。</summary>
    public IReadOnlyList<ProviderConfigFieldMetadata> ConfigFields { get; init; } = Array.Empty<ProviderConfigFieldMetadata>();

    /// <summary>能力矩阵定义。</summary>
    public IReadOnlyList<ProviderCapabilityMetadata> Capabilities { get; init; } = Array.Empty<ProviderCapabilityMetadata>();
}

/// <summary>
/// Provider 场景配置字段元数据。
/// </summary>
public sealed class ProviderConfigFieldMetadata
{
    /// <summary>字段键名。</summary>
    public required string Key { get; init; }

    /// <summary>字段展示名。</summary>
    public required string DisplayName { get; init; }

    /// <summary>字段说明。</summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>是否为 Secret 字段。</summary>
    public bool IsSecret { get; init; }

    /// <summary>是否必填。</summary>
    public bool IsRequired { get; init; }

    /// <summary>输入框占位提示。</summary>
    public string? Placeholder { get; init; }
}

/// <summary>
/// Provider 能力元数据：声明某场景某能力支持的主体类型。
/// </summary>
public sealed class ProviderCapabilityMetadata
{
    /// <summary>能力键。</summary>
    public required string Key { get; init; }

    /// <summary>能力展示名。</summary>
    public required string DisplayName { get; init; }

    /// <summary>能力说明。</summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>支持该能力的主体类型。</summary>
    public IReadOnlyList<SubjectType> SupportedSubjectTypes { get; init; } = Array.Empty<SubjectType>();
}
