namespace abcsxl.identity.Application.Auth.Audit;

/// <summary>
/// 审计日志写入与查询服务。
/// </summary>
public interface IAuditLogService
{
    /// <summary>写入审计记录（不得包含 Secret、验证码、密码明文）。</summary>
    Task WriteAsync(
        Guid? tenantId,
        Guid? actorUserId,
        string? actorUserName,
        string action,
        string? resourceType = null,
        string? resourceId = null,
        string? detail = null,
        string? ipAddress = null,
        CancellationToken cancellationToken = default);

    /// <summary>按条件分页查询审计记录（按时间倒序）。</summary>
    Task<IReadOnlyList<AuditLogItem>> QueryAsync(
        Guid? tenantId,
        string? action,
        int take = 100,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// 审计日志展示项。
/// </summary>
public sealed class AuditLogItem
{
    /// <summary>主键。</summary>
    public Guid Id { get; init; }

    /// <summary>租户主键。</summary>
    public Guid? TenantId { get; init; }

    /// <summary>操作者用户主键。</summary>
    public Guid? ActorUserId { get; init; }

    /// <summary>操作者用户名。</summary>
    public string? ActorUserName { get; init; }

    /// <summary>动作。</summary>
    public string Action { get; init; } = string.Empty;

    /// <summary>资源类型。</summary>
    public string? ResourceType { get; init; }

    /// <summary>资源标识。</summary>
    public string? ResourceId { get; init; }

    /// <summary>详情摘要。</summary>
    public string? Detail { get; init; }

    /// <summary>来源 IP。</summary>
    public string? IpAddress { get; init; }

    /// <summary>时间（UTC）。</summary>
    public DateTime CreatedAt { get; init; }
}
