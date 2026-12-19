using System.Threading.Channels;
using abcsxl.identity.Application.Auth.Logout;

namespace abcsxl.identity.Infrastructure.Logout;

/// <summary>基于 Channel 的内存登出通知队列（单消费者）。</summary>
public sealed class LogoutNotificationQueue : ILogoutNotificationQueue
{
    private readonly Channel<(Guid TenantId, Guid UserId)> _channel =
        Channel.CreateUnbounded<(Guid, Guid)>(new UnboundedChannelOptions { SingleReader = true });

    /// <summary>读取端，供后台服务消费。</summary>
    public ChannelReader<(Guid TenantId, Guid UserId)> Reader => _channel.Reader;

    /// <inheritdoc />
    public void Enqueue(Guid tenantId, Guid userId)
        => _channel.Writer.TryWrite((tenantId, userId));
}
