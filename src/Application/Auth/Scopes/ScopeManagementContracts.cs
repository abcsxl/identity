using abcsxl.identity.Application.Common;

namespace abcsxl.identity.Application.Auth.Scopes;

/// <summary>
/// 租户 Scope 公开信息。
/// </summary>
public sealed class TenantScopeInfo
{
    /// <summary>主键。</summary>
    public Guid Id { get; init; }
    /// <summary>Scope 名称。</summary>
    public string Name { get; init; } = string.Empty;
    /// <summary>展示名称。</summary>
    public string DisplayName { get; init; } = string.Empty;
    /// <summary>描述。</summary>
    public string? Description { get; init; }
    /// <summary>受众列表。</summary>
    public IReadOnlyList<string> Audiences { get; init; } = Array.Empty<string>();
    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; init; }
    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; init; }
}

/// <summary>
/// 创建/更新租户 Scope 请求。
/// </summary>
public sealed class TenantScopeRequest
{
    /// <summary>Scope 名称（创建时必填，更新时忽略）。</summary>
    public string? Name { get; set; }
    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }
    /// <summary>描述。</summary>
    public string? Description { get; set; }
    /// <summary>受众列表。</summary>
    public List<string>? Audiences { get; set; }
    /// <summary>是否启用（更新时使用）。</summary>
    public bool IsEnabled { get; set; } = true;
}

/// <summary>
/// 租户 Scope 管理服务：维护 scope 名称到受众（aud）的映射，并供令牌签发时解析受众。
/// </summary>
public interface IScopeManagementService
{
    /// <summary>列出目标租户的 scope。</summary>
    /// <summary>分页列出目标租户 Scope（可按名称/展示名过滤）。</summary>
    Task<PagedResult<TenantScopeInfo>> ListAsync(Guid tenantId, string? keyword, int page = 1, int pageSize = 20, CancellationToken cancellationToken = default);

    /// <summary>创建租户 scope；名称重复抛异常。</summary>
    Task<TenantScopeInfo> CreateAsync(Guid tenantId, TenantScopeRequest request, CancellationToken cancellationToken = default);

    /// <summary>更新租户 scope（受众、展示名、启用状态）。</summary>
    Task<TenantScopeInfo> UpdateAsync(Guid tenantId, string name, TenantScopeRequest request, CancellationToken cancellationToken = default);

    /// <summary>删除租户 scope。</summary>
    Task DeleteAsync(Guid tenantId, string name, CancellationToken cancellationToken = default);

    /// <summary>根据请求的 scope 列表解析去重后的受众列表（仅启用的租户 scope 生效）。</summary>
    Task<IReadOnlyList<string>> GetAudiencesForScopesAsync(Guid tenantId, IEnumerable<string> scopes, CancellationToken cancellationToken = default);
}
