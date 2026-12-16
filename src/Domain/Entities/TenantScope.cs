namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户级 Scope 定义：声明租户可申请的 scope 名称及其对应的受众（Audience/Resource）列表。
/// </summary>
public class TenantScope
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>所属租户主键。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>Scope 名称（租户内唯一，如 api:internal、api:sync）。</summary>
    public string Name { get; private set; } = string.Empty;

    /// <summary>展示名称。</summary>
    public string DisplayName { get; private set; } = string.Empty;

    /// <summary>描述。</summary>
    public string? Description { get; private set; }

    /// <summary>受众列表（逗号分隔，作为 access_token 的 aud 写入）。</summary>
    public string Audiences { get; private set; } = string.Empty;

    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; private set; } = true;

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private TenantScope() { }

    /// <summary>创建一个启用的租户 scope。</summary>
    public static TenantScope Create(Guid tenantId, string name, string displayName, string? description, IEnumerable<string> audiences)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Scope 名称不能为空。", nameof(name));
        var normalizedName = name.Trim().ToLowerInvariant();

        return new TenantScope
        {
            TenantId = tenantId,
            Name = normalizedName,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? normalizedName : displayName.Trim(),
            Description = description,
            Audiences = NormalizeAudiences(audiences),
            IsEnabled = true,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>更新租户 scope 定义。</summary>
    public void Update(string displayName, string? description, IEnumerable<string> audiences, bool isEnabled)
    {
        DisplayName = string.IsNullOrWhiteSpace(displayName) ? Name : displayName.Trim();
        Description = description;
        Audiences = NormalizeAudiences(audiences);
        IsEnabled = isEnabled;
        UpdatedAt = DateTime.UtcNow;
    }

    /// <summary>获取受众数组。</summary>
    public IReadOnlyList<string> GetAudienceList()
    {
        return Audiences.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>归一化受众列表（去空白、去重、保持原大小写的小写形式）。</summary>
    private static string NormalizeAudiences(IEnumerable<string>? audiences)
    {
        var list = (audiences ?? Array.Empty<string>())
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x.Trim().ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        return string.Join(",", list);
    }
}
