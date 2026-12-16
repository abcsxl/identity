namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 认证服务审计日志：记录登录、绑定/合并、管理操作等关键事件，不保存 Secret/验证码明文。
/// </summary>
public class AuditLog
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>所属租户主键。</summary>
    public Guid? TenantId { get; private set; }

    /// <summary>操作者用户主键（匿名操作可为空）。</summary>
    public Guid? ActorUserId { get; private set; }

    /// <summary>操作者用户名/标识。</summary>
    public string? ActorUserName { get; private set; }

    /// <summary>动作标识（如 provider.config.save、login.password.success）。</summary>
    public string Action { get; private set; } = string.Empty;

    /// <summary>资源类型。</summary>
    public string? ResourceType { get; private set; }

    /// <summary>资源标识。</summary>
    public string? ResourceId { get; private set; }

    /// <summary>详情摘要（禁止写入密钥/验证码/密码等敏感信息）。</summary>
    public string? Detail { get; private set; }

    /// <summary>来源 IP。</summary>
    public string? IpAddress { get; private set; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private AuditLog() { }

    /// <summary>创建审计记录。</summary>
    public static AuditLog Create(
        Guid? tenantId,
        Guid? actorUserId,
        string? actorUserName,
        string action,
        string? resourceType,
        string? resourceId,
        string? detail,
        string? ipAddress)
    {
        if (string.IsNullOrWhiteSpace(action))
            throw new ArgumentException("审计动作不能为空。", nameof(action));

        return new AuditLog
        {
            TenantId = tenantId,
            ActorUserId = actorUserId,
            ActorUserName = actorUserName,
            Action = action.Trim(),
            ResourceType = resourceType,
            ResourceId = resourceId,
            Detail = detail,
            IpAddress = ipAddress,
            CreatedAt = DateTime.UtcNow
        };
    }
}
