using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户设置服务实现：租户覆盖 > system 租户平台默认 > 内置默认，全量校验与硬边界保护。
/// </summary>
public sealed class TenantSettingsService : ITenantSettingsService
{
    private readonly IdentityDbContext _dbContext;
    private readonly ITenantSettingSchemaRegistry _schemaRegistry;

    /// <summary>构造函数。</summary>
    public TenantSettingsService(IdentityDbContext dbContext, ITenantSettingSchemaRegistry schemaRegistry)
    {
        _dbContext = dbContext;
        _schemaRegistry = schemaRegistry;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, string>> GetNamespaceAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default)
    {
        var definitions = EnsureNamespace(@namespace);
        var result = definitions.ToDictionary(x => x.Key, x => x.DefaultValue, StringComparer.OrdinalIgnoreCase);

        var systemTenantId = await _dbContext.Tenants
            .Where(x => x.Code == "system")
            .Select(x => (Guid?)x.Id)
            .FirstOrDefaultAsync(cancellationToken);
        if (systemTenantId.HasValue && systemTenantId.Value != tenantId)
        {
            var platformValues = await _dbContext.TenantSettings
                .AsNoTracking()
                .Where(x => x.TenantId == systemTenantId.Value && x.Namespace == @namespace)
                .ToListAsync(cancellationToken);
            foreach (var item in platformValues)
            {
                if (result.ContainsKey(item.Key))
                    result[item.Key] = item.Value;
            }
        }

        var tenantValues = await _dbContext.TenantSettings
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.Namespace == @namespace)
            .ToListAsync(cancellationToken);
        foreach (var item in tenantValues)
        {
            if (result.ContainsKey(item.Key))
                result[item.Key] = item.Value;
        }

        return result;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, string>> GetTenantOverridesAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default)
    {
        EnsureNamespace(@namespace);
        var values = await _dbContext.TenantSettings
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.Namespace == @namespace)
            .ToListAsync(cancellationToken);
        return values.ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, string>> SaveNamespaceAsync(Guid tenantId, string @namespace, IReadOnlyDictionary<string, string?> values, CancellationToken cancellationToken = default)
    {
        var definitions = EnsureNamespace(@namespace);
        var tenantExists = await _dbContext.Tenants.AnyAsync(x => x.Id == tenantId, cancellationToken);
        if (!tenantExists)
            throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);

        var knownKeys = definitions.Select(x => x.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var key in values.Keys)
        {
            if (!knownKeys.Contains(key))
                throw new AuthOperationException("INVALID_SETTING_KEY", $"未知配置项: {@namespace}.{key}");
        }

        var normalizedValues = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var definition in definitions)
        {
            if (!values.TryGetValue(definition.Key, out var raw))
                continue;
            normalizedValues[definition.Key] = string.IsNullOrWhiteSpace(raw)
                ? null
                : NormalizeValue(definition, raw);
        }

        var existing = await _dbContext.TenantSettings
            .Where(x => x.TenantId == tenantId && x.Namespace == @namespace)
            .ToListAsync(cancellationToken);
        var byKey = existing.ToDictionary(x => x.Key, StringComparer.OrdinalIgnoreCase);

        foreach (var pair in normalizedValues)
        {
            if (pair.Value is null)
            {
                if (byKey.TryGetValue(pair.Key, out var toRemove))
                    _dbContext.TenantSettings.Remove(toRemove);
                continue;
            }

            if (byKey.TryGetValue(pair.Key, out var row))
            {
                row.Update(pair.Value);
            }
            else
            {
                _dbContext.TenantSettings.Add(TenantSetting.Create(tenantId, @namespace, pair.Key, pair.Value));
            }
        }

        await _dbContext.SaveChangesAsync(cancellationToken);
        return await GetNamespaceAsync(tenantId, @namespace, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, string>> DeleteNamespaceAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default)
    {
        EnsureNamespace(@namespace);
        var existing = await _dbContext.TenantSettings
            .Where(x => x.TenantId == tenantId && x.Namespace == @namespace)
            .ToListAsync(cancellationToken);
        if (existing.Count > 0)
        {
            _dbContext.TenantSettings.RemoveRange(existing);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        return await GetNamespaceAsync(tenantId, @namespace, cancellationToken);
    }

    /// <inheritdoc />
    public string NormalizeValue(TenantSettingDefinition definition, string? rawValue)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
            throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 不能为空。");

        var value = rawValue.Trim();
        switch (definition.ValueType)
        {
            case TenantSettingValueType.Int:
                if (!int.TryParse(value, out var intValue))
                    throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 必须为整数。");
                if ((definition.MinValue.HasValue && intValue < definition.MinValue.Value) ||
                    (definition.MaxValue.HasValue && intValue > definition.MaxValue.Value))
                {
                    throw new AuthOperationException(
                        "INVALID_SETTING_VALUE",
                        $"{definition.DisplayName} 必须在 {definition.MinValue ?? int.MinValue} 到 {definition.MaxValue ?? int.MaxValue} 之间。");
                }
                return intValue.ToString();
            case TenantSettingValueType.Bool:
                if (!bool.TryParse(value, out var boolValue))
                    throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 必须为 true/false。");
                return boolValue ? "true" : "false";
            case TenantSettingValueType.String:
                // 字符串配置禁止空白与控制字符，并按定义限制最大长度，避免写入不可见或超长值。
                if (value.Any(char.IsWhiteSpace) || value.Any(char.IsControl))
                    throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 不能包含空白或控制字符。");
                if (definition.MaxLength.HasValue && value.Length > definition.MaxLength.Value)
                    throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 长度不能超过 {definition.MaxLength.Value} 个字符。");
                return value;
            case TenantSettingValueType.StringList:
                var items = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(x => x.ToLowerInvariant())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (items.Count == 0)
                    throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 至少需要一个值。");
                if (definition.AllowedValues is { Count: > 0 })
                {
                    var invalid = items.FirstOrDefault(x => !definition.AllowedValues.Contains(x, StringComparer.OrdinalIgnoreCase));
                    if (invalid is not null)
                        throw new AuthOperationException("INVALID_SETTING_VALUE", $"{definition.DisplayName} 包含不支持的值: {invalid}");
                }
                return string.Join(",", items);
            default:
                throw new AuthOperationException("INVALID_SETTING_VALUE", "不支持的配置值类型。");
        }
    }

    /// <summary>校验命名空间存在并返回定义列表。</summary>
    private IReadOnlyList<TenantSettingDefinition> EnsureNamespace(string @namespace)
    {
        var definitions = _schemaRegistry.GetNamespace(@namespace);
        if (definitions.Count == 0)
            throw new AuthOperationException("SETTING_NAMESPACE_NOT_FOUND", $"未知配置命名空间: {@namespace}", 404);
        return definitions;
    }
}
