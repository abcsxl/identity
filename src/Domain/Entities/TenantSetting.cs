namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户级配置项：按命名空间 + 键存储覆盖值，未配置时回退平台/内置默认值。
/// </summary>
public class TenantSetting
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>所属租户主键。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>配置命名空间（如 login/sms/token）。</summary>
    public string Namespace { get; private set; } = string.Empty;

    /// <summary>配置键。</summary>
    public string Key { get; private set; } = string.Empty;

    /// <summary>配置值（统一以字符串保存，读取时按目录类型解析）。</summary>
    public string Value { get; private set; } = string.Empty;

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private TenantSetting() { }

    /// <summary>创建配置项。</summary>
    public static TenantSetting Create(Guid tenantId, string @namespace, string key, string value)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(@namespace))
            throw new ArgumentException("配置命名空间不能为空。", nameof(@namespace));
        if (string.IsNullOrWhiteSpace(key))
            throw new ArgumentException("配置键不能为空。", nameof(key));

        return new TenantSetting
        {
            TenantId = tenantId,
            Namespace = @namespace.Trim(),
            Key = key.Trim(),
            Value = value,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>更新配置值。</summary>
    public void Update(string value)
    {
        Value = value;
        UpdatedAt = DateTime.UtcNow;
    }
}
