using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.Application.Auth.Clients;

/// <summary>
/// 客户端渠道策略服务：解析客户端渠道类型并执行账号层级隔离与授权类型边界规则。
/// </summary>
public interface IClientPolicyService
{
    /// <summary>按客户端标识查询策略；未配置时返回 null。</summary>
    Task<TenantClientPolicy?> FindAsync(string clientId, CancellationToken cancellationToken = default);

    /// <summary>获取客户端生效策略；未配置时按公开客户端（禁止后台账号）处理。</summary>
    Task<TenantClientPolicy> GetEffectiveAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default);

    /// <summary>判断用户是否为后台账号（账号标记或管理员角色）。</summary>
    Task<bool> IsBackendAccountAsync(ApplicationUser user, CancellationToken cancellationToken = default);

    /// <summary>校验客户端是否允许用户登录（Service 渠道不允许用户登录）。</summary>
    Task EnsureUserLoginChannelAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default);

    /// <summary>校验用户是否允许通过该客户端登录（公开渠道禁止后台账号）。</summary>
    Task EnsureUserLoginAllowedAsync(Guid tenantId, string clientId, ApplicationUser user, CancellationToken cancellationToken = default);

    /// <summary>校验客户端是否允许 client_credentials（仅 Service 渠道允许）。</summary>
    Task EnsureClientCredentialsAllowedAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default);
}
