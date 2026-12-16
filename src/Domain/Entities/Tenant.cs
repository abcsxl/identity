namespace com.abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户（Realm）实体，定义认证服务的隔离边界与登录策略归属。
/// </summary>
public class Tenant
{
    /// <summary>租户主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>租户标识（Realm 名称），全局唯一。</summary>
    public string Realm { get; private set; } = string.Empty;

    /// <summary>租户展示名称。</summary>
    public string DisplayName { get; private set; } = string.Empty;

    /// <summary>租户描述，可选。</summary>
    public string? Description { get; private set; }

    /// <summary>租户是否启用。</summary>
    public bool IsEnabled { get; private set; } = true;

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private Tenant() { }

    /// <summary>创建一个新的启用的租户。</summary>
    public static Tenant Create(string realm, string displayName, string? description = null)
    {
        if (string.IsNullOrWhiteSpace(realm))
            throw new ArgumentException("租户标识不能为空。", nameof(realm));
        if (string.IsNullOrWhiteSpace(displayName))
            throw new ArgumentException("租户名称不能为空。", nameof(displayName));

        return new Tenant
        {
            Realm = realm.Trim(),
            DisplayName = displayName.Trim(),
            Description = description,
            IsEnabled = true,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>更新租户展示信息与启用状态。</summary>
    public void Update(string displayName, string? description, bool isEnabled)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            throw new ArgumentException("租户名称不能为空。", nameof(displayName));

        DisplayName = displayName.Trim();
        Description = description;
        IsEnabled = isEnabled;
        UpdatedAt = DateTime.UtcNow;
    }
}
