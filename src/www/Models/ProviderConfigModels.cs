using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.www.Models;

/// <summary>
/// Provider 配置管理页视图模型。
/// </summary>
public class AdminProvidersViewModel
{
    /// <summary>当前目标租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>当前目标租户 Realm。</summary>
    public string TenantRealm { get; set; } = string.Empty;

    /// <summary>当前目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;

    /// <summary>当前用户是否为平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }

    /// <summary>可选择的租户列表（平台管理员使用）。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();

    /// <summary>全部场景元数据。</summary>
    public IReadOnlyList<ProviderScenarioMetadata> Scenarios { get; set; } = Array.Empty<ProviderScenarioMetadata>();

    /// <summary>当前选中的场景元数据。</summary>
    public ProviderScenarioMetadata? SelectedScenario { get; set; }

    /// <summary>当前选中的场景配置摘要。</summary>
    public ProviderConfigSummary? SelectedConfig { get; set; }

    /// <summary>操作提示消息。</summary>
    public string? Message { get; set; }
}

/// <summary>
/// Provider 配置表单提交模型。
/// </summary>
public class ProviderConfigFormModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>场景标识。</summary>
    public string ScenarioKey { get; set; } = string.Empty;

    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; set; }

    /// <summary>主体类型。</summary>
    public SubjectType SubjectType { get; set; } = SubjectType.Personal;

    /// <summary>公开配置字段。</summary>
    public Dictionary<string, string?> PublicConfig { get; set; } = new();

    /// <summary>Secret 字段更新值（空值不修改）。</summary>
    public Dictionary<string, string?> SecretConfig { get; set; } = new();

    /// <summary>要清除的 Secret 字段。</summary>
    public List<string> ClearSecretFields { get; set; } = new();
}
