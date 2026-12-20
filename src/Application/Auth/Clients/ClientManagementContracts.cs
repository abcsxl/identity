using abcsxl.identity.Application.Common;
using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Clients;

/// <summary>
/// 租户客户端公开信息（不返回 ClientSecret 明文）。
/// </summary>
public sealed class TenantClientInfo
{
    /// <summary>ClientId。</summary>
    public string ClientId { get; init; } = string.Empty;
    /// <summary>展示名称。</summary>
    public string DisplayName { get; init; } = string.Empty;
    /// <summary>客户端类型：public / confidential。</summary>
    public string ClientType { get; init; } = "confidential";
    /// <summary>渠道类型。</summary>
    public ClientChannel Channel { get; init; }
    /// <summary>是否允许后台账号登录。</summary>
    public bool AllowBackendAccounts { get; init; }
    /// <summary>是否已配置密钥。</summary>
    public bool SecretConfigured { get; init; }
    /// <summary>允许的授权类型。</summary>
    public IReadOnlyList<string> AllowedGrantTypes { get; init; } = Array.Empty<string>();
    /// <summary>允许的 scope。</summary>
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();
    /// <summary>回调地址。</summary>
    public IReadOnlyList<string> RedirectUris { get; init; } = Array.Empty<string>();
    /// <summary>登出回调地址。</summary>
    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = Array.Empty<string>();
    /// <summary>后端登出通知地址（back-channel logout）。</summary>
    public string? BackchannelLogoutUri { get; init; }
    /// <summary>浏览器登出通知地址（front-channel logout）。</summary>
    public string? FrontchannelLogoutUri { get; init; }
}

/// <summary>
/// 创建/更新租户客户端请求。
/// </summary>
public sealed class TenantClientRequest
{
    /// <summary>ClientId（创建时必填；更新时作为路径标识）。</summary>
    public string? ClientId { get; set; }
    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }
    /// <summary>客户端类型：public / confidential，默认 confidential。</summary>
    public string? ClientType { get; set; }
    /// <summary>渠道类型：public / admin / service，默认 public。</summary>
    public string? Channel { get; set; }
    /// <summary>是否允许后台账号；留空按渠道默认。</summary>
    public bool? AllowBackendAccounts { get; set; }
    /// <summary>客户端密钥；创建 confidential 时必填，更新时留空表示保持不变。</summary>
    public string? ClientSecret { get; set; }
    /// <summary>允许的授权类型。</summary>
    public List<string>? AllowedGrantTypes { get; set; }
    /// <summary>允许的 scope。</summary>
    public List<string>? Scopes { get; set; }
    /// <summary>回调地址。</summary>
    public List<string>? RedirectUris { get; set; }
    /// <summary>登出回调地址。</summary>
    public List<string>? PostLogoutRedirectUris { get; set; }
    /// <summary>后端登出通知地址（back-channel logout，http/https 绝对地址）。</summary>
    public string? BackchannelLogoutUri { get; set; }
    /// <summary>浏览器登出通知地址（front-channel logout，http/https 绝对地址）。</summary>
    public string? FrontchannelLogoutUri { get; set; }
}

/// <summary>
/// 租户客户端管理服务：基于 OpenIddict 注册与更新客户端，并同步渠道策略。
/// </summary>
public interface IClientManagementService
{
    /// <summary>分页列出目标租户客户端（可按 ClientId/展示名过滤）。</summary>
    Task<PagedResult<TenantClientInfo>> ListAsync(Guid tenantId, string? keyword, int page = 1, int pageSize = 20, CancellationToken cancellationToken = default);

    /// <summary>创建客户端并写入租户归属与渠道策略。</summary>
    Task<TenantClientInfo> CreateAsync(Guid tenantId, TenantClientRequest request, CancellationToken cancellationToken = default);

    /// <summary>更新客户端配置（ClientId 不可改）。</summary>
    Task<TenantClientInfo> UpdateAsync(Guid tenantId, string clientId, TenantClientRequest request, CancellationToken cancellationToken = default);

    /// <summary>删除客户端及其策略。</summary>
    Task DeleteAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default);
}
