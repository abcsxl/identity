using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户第三方登录场景配置：公开配置明文 JSON，Secret 字段使用信封加密密文存储。
/// </summary>
public class TenantProviderConfig
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>所属租户主键。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>Provider 平台标识（wechat/douyin/alipay/phone）。</summary>
    public string ProviderKey { get; private set; } = string.Empty;

    /// <summary>场景标识（如 wechat-miniprogram）。</summary>
    public string ScenarioKey { get; private set; } = string.Empty;

    /// <summary>是否启用该登录场景。</summary>
    public bool IsEnabled { get; private set; }

    /// <summary>平台应用主体类型。</summary>
    public SubjectType SubjectType { get; private set; } = SubjectType.Personal;

    /// <summary>公开配置 JSON 文本。</summary>
    public string PublicConfigJson { get; private set; } = "{}";

    /// <summary>Secret 配置信封加密密文，未配置时为 null。</summary>
    public string? SecretConfigCiphertext { get; private set; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private TenantProviderConfig() { }

    /// <summary>创建新的租户场景配置。</summary>
    public static TenantProviderConfig Create(Guid tenantId, string providerKey, string scenarioKey)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(providerKey))
            throw new ArgumentException("Provider 标识不能为空。", nameof(providerKey));
        if (string.IsNullOrWhiteSpace(scenarioKey))
            throw new ArgumentException("场景标识不能为空。", nameof(scenarioKey));

        return new TenantProviderConfig
        {
            TenantId = tenantId,
            ProviderKey = providerKey.Trim(),
            ScenarioKey = scenarioKey.Trim(),
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>更新场景配置内容与启用状态。</summary>
    public void Update(bool isEnabled, SubjectType subjectType, string publicConfigJson, string? secretConfigCiphertext)
    {
        IsEnabled = isEnabled;
        SubjectType = subjectType;
        PublicConfigJson = string.IsNullOrWhiteSpace(publicConfigJson) ? "{}" : publicConfigJson;
        SecretConfigCiphertext = secretConfigCiphertext;
        UpdatedAt = DateTime.UtcNow;
    }

    /// <summary>更新 Secret 配置密文（Secret 迁移用，保持公开配置与启停状态不变）。</summary>
    public void UpdateSecretCiphertext(string? secretConfigCiphertext)
    {
        SecretConfigCiphertext = secretConfigCiphertext;
        UpdatedAt = DateTime.UtcNow;
    }
}
