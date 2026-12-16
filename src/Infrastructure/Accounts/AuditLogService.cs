using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 审计日志服务实现。
/// </summary>
public sealed class AuditLogService : IAuditLogService
{
    private readonly IdentityDbContext _dbContext;

    /// <summary>构造函数。</summary>
    public AuditLogService(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    /// <inheritdoc />
    public async Task WriteAsync(
        Guid? tenantId,
        Guid? actorUserId,
        string? actorUserName,
        string action,
        string? resourceType = null,
        string? resourceId = null,
        string? detail = null,
        string? ipAddress = null,
        CancellationToken cancellationToken = default)
    {
        var log = AuditLog.Create(
            tenantId,
            actorUserId,
            actorUserName,
            action,
            resourceType,
            resourceId,
            Truncate(detail, 1000),
            Truncate(ipAddress, 64));
        _dbContext.AuditLogs.Add(log);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<AuditLogItem>> QueryAsync(
        Guid? tenantId,
        string? action,
        int take = 100,
        CancellationToken cancellationToken = default)
    {
        var query = _dbContext.AuditLogs.AsNoTracking().AsQueryable();
        if (tenantId.HasValue)
            query = query.Where(x => x.TenantId == tenantId.Value);
        if (!string.IsNullOrWhiteSpace(action))
            query = query.Where(x => x.Action == action.Trim());

        var limit = Math.Clamp(take, 1, 500);
        return await query
            .OrderByDescending(x => x.CreatedAt)
            .Take(limit)
            .Select(x => new AuditLogItem
            {
                Id = x.Id,
                TenantId = x.TenantId,
                ActorUserId = x.ActorUserId,
                ActorUserName = x.ActorUserName,
                Action = x.Action,
                ResourceType = x.ResourceType,
                ResourceId = x.ResourceId,
                Detail = x.Detail,
                IpAddress = x.IpAddress,
                CreatedAt = x.CreatedAt
            })
            .ToListAsync(cancellationToken);
    }

    /// <summary>截断过长文本，避免日志表字段溢出。</summary>
    private static string? Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value))
            return value;
        return value.Length <= maxLength ? value : value[..maxLength];
    }
}
