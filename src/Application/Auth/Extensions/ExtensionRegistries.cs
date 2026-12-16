using abcsxl.identity.Application.Auth.TenantSettings;

namespace abcsxl.identity.Application.Auth.Extensions;

/// <summary>
/// 租户配置目录扩展注册表：合并内置配置定义与部署方注册的扩展定义。
/// </summary>
public interface ITenantSettingSchemaRegistry
{
    /// <summary>获取全部配置定义。</summary>
    IReadOnlyList<TenantSettingDefinition> GetAll();

    /// <summary>获取指定命名空间的配置定义。</summary>
    IReadOnlyList<TenantSettingDefinition> GetNamespace(string @namespace);

    /// <summary>查找指定配置项定义。</summary>
    TenantSettingDefinition? Find(string @namespace, string key);
}

/// <summary>
/// 默认配置目录扩展注册表实现。
/// </summary>
public sealed class TenantSettingSchemaRegistry : ITenantSettingSchemaRegistry
{
    private readonly IReadOnlyList<TenantSettingDefinition> _definitions;

    /// <summary>构造函数，合并内置定义与扩展定义。</summary>
    public TenantSettingSchemaRegistry(IEnumerable<IConfigSchemaProvider>? providers = null)
    {
        var merged = new List<TenantSettingDefinition>(TenantSettingCatalog.Definitions);
        var keys = merged.Select(x => (x.Namespace.ToLowerInvariant(), x.Key.ToLowerInvariant())).ToHashSet();
        foreach (var provider in providers ?? Enumerable.Empty<IConfigSchemaProvider>())
        {
            foreach (var definition in provider.GetDefinitions())
            {
                var key = (definition.Namespace.ToLowerInvariant(), definition.Key.ToLowerInvariant());
                if (keys.Add(key))
                    merged.Add(definition);
            }
        }
        _definitions = merged;
    }

    /// <inheritdoc />
    public IReadOnlyList<TenantSettingDefinition> GetAll() => _definitions;

    /// <inheritdoc />
    public IReadOnlyList<TenantSettingDefinition> GetNamespace(string @namespace)
    {
        return _definitions.Where(x => string.Equals(x.Namespace, @namespace, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    /// <inheritdoc />
    public TenantSettingDefinition? Find(string @namespace, string key)
    {
        return _definitions.FirstOrDefault(x =>
            string.Equals(x.Namespace, @namespace, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Key, key, StringComparison.OrdinalIgnoreCase));
    }
}
