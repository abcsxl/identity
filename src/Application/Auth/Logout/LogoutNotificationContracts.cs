namespace abcsxl.identity.Application.Auth.Logout;

/// <summary>
/// 登出通知：向客户端登记的地址投递 back-channel logout（签名 logout token），
/// 并返回 front-channel 地址供浏览器 iframe 通知。
/// 当前按用户（sub）通知，尚未携带会话标识（sid）。
/// </summary>
public interface ILogoutNotificationService
{
    /// <summary>向租户内登记了 back-channel 地址的客户端投递登出令牌。</summary>
    Task NotifyBackchannelAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>获取需要 front-channel 通知的客户端登出地址。</summary>
    Task<IReadOnlyList<string>> GetFrontchannelUrisAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);
}
