namespace abcsxl.identity.Application.Auth.Logout;

/// <summary>
/// 登出通知队列：请求线程只负责入队，由后台服务完成网络投递，避免登出被慢客户端拖住。
/// </summary>
public interface ILogoutNotificationQueue
{
    /// <summary>入队一次 back-channel 登出通知。</summary>
    void Enqueue(Guid tenantId, Guid userId);
}
