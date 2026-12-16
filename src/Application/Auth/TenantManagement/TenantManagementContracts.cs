using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.Application.Auth.TenantManagement;

/// <summary>
/// 租户管理服务：平台管理员创建/更新/启停租户。
/// </summary>
public interface ITenantManagementService
{
    /// <summary>创建租户；Realm 已存在时抛出 AuthOperationException。</summary>
    Task<Tenant> CreateAsync(string realm, string displayName, string? description, CancellationToken cancellationToken = default);

    /// <summary>更新租户展示信息与启停状态。</summary>
    Task<Tenant> UpdateAsync(Guid tenantId, string displayName, string? description, bool isEnabled, CancellationToken cancellationToken = default);
}
