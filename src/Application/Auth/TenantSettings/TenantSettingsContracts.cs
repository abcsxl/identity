namespace abcsxl.identity.Application.Auth.TenantSettings;

/// <summary>
/// 租户设置服务：读取生效值、保存租户覆盖值、删除覆盖、配置校验与平台默认回退。
/// </summary>
public interface ITenantSettingsService
{
    /// <summary>获取指定命名空间的生效配置（租户覆盖 > 平台默认(system 租户) > 内置默认）。</summary>
    Task<IReadOnlyDictionary<string, string>> GetNamespaceAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default);

    /// <summary>获取指定命名空间的租户显式覆盖值。</summary>
    Task<IReadOnlyDictionary<string, string>> GetTenantOverridesAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default);

    /// <summary>保存命名空间配置（全量校验，空值表示删除覆盖），返回生效配置。</summary>
    Task<IReadOnlyDictionary<string, string>> SaveNamespaceAsync(Guid tenantId, string @namespace, IReadOnlyDictionary<string, string?> values, CancellationToken cancellationToken = default);

    /// <summary>删除指定命名空间所有租户覆盖值，返回生效配置。</summary>
    Task<IReadOnlyDictionary<string, string>> DeleteNamespaceAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default);

    /// <summary>校验并归一化单个配置值；无效时抛出 AuthOperationException。</summary>
    string NormalizeValue(TenantSettingDefinition definition, string? rawValue);
}
