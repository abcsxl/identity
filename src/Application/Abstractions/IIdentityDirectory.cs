using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.Application.Abstractions;

/// <summary>
/// 认证目录查询服务：为 Web 宿主提供租户、客户端与用户的基础只读查询。
/// </summary>
public interface IIdentityDirectory
{
    /// <summary>获取全部租户（按创建顺序）。</summary>
    Task<IReadOnlyList<Tenant>> GetTenantsAsync(CancellationToken cancellationToken = default);

    /// <summary>按 Realm 查询租户。</summary>
    Task<Tenant?> FindTenantByRealmAsync(string realm, CancellationToken cancellationToken = default);

    /// <summary>按客户端标识解析所属租户主键。</summary>
    Task<Guid?> FindTenantIdByClientIdAsync(string clientId, CancellationToken cancellationToken = default);

    /// <summary>在指定租户内按用户名查询用户。</summary>
    Task<ApplicationUser?> FindUserByNameAsync(Guid tenantId, string userName, CancellationToken cancellationToken = default);

    /// <summary>按主键查询用户。</summary>
    Task<ApplicationUser?> FindUserByIdAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>在指定租户内按手机号（E.164）查询用户。</summary>
    Task<ApplicationUser?> FindUserByPhoneAsync(Guid tenantId, string phoneNumber, CancellationToken cancellationToken = default);

    /// <summary>在指定租户内按外部登录提供者与外部标识查询用户。</summary>
    Task<ApplicationUser?> FindUserByLoginAsync(Guid tenantId, string loginProvider, string providerKey, CancellationToken cancellationToken = default);
}
