using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户客户端策略：记录客户端渠道类型与是否允许后台账号登录，用于渠道隔离与账号层级边界。
/// </summary>
public class TenantClientPolicy
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>所属租户主键。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>OpenIddict 客户端标识（全局唯一）。</summary>
    public string ClientId { get; private set; } = string.Empty;

    /// <summary>客户端渠道类型。</summary>
    public ClientChannel Channel { get; private set; } = ClientChannel.Public;

    /// <summary>是否允许后台账号登录（默认 Public=false、Admin=true、Service=false）。</summary>
    public bool AllowBackendAccounts { get; private set; }

    /// <summary>后端登出通知地址（OIDC back-channel logout）。</summary>
    public string? BackchannelLogoutUri { get; private set; }

    /// <summary>浏览器登出通知地址（front-channel logout）。</summary>
    public string? FrontchannelLogoutUri { get; private set; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private TenantClientPolicy() { }

    /// <summary>创建客户端策略。</summary>
    public static TenantClientPolicy Create(Guid tenantId, string clientId, ClientChannel channel, bool allowBackendAccounts, string? backchannelLogoutUri = null, string? frontchannelLogoutUri = null)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(clientId))
            throw new ArgumentException("客户端标识不能为空。", nameof(clientId));

        return new TenantClientPolicy
        {
            TenantId = tenantId,
            ClientId = clientId.Trim(),
            Channel = channel,
            AllowBackendAccounts = allowBackendAccounts,
            BackchannelLogoutUri = backchannelLogoutUri,
            FrontchannelLogoutUri = frontchannelLogoutUri,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>更新客户端策略。</summary>
    public void Update(ClientChannel channel, bool allowBackendAccounts, string? backchannelLogoutUri = null, string? frontchannelLogoutUri = null)
    {
        Channel = channel;
        AllowBackendAccounts = allowBackendAccounts;
        BackchannelLogoutUri = backchannelLogoutUri;
        FrontchannelLogoutUri = frontchannelLogoutUri;
        UpdatedAt = DateTime.UtcNow;
    }
}
