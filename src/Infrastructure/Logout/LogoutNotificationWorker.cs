using abcsxl.identity.Application.Auth.Logout;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Logout;

/// <summary>
/// 登出通知后台投递器：从内存队列读取任务，在独立作用域里执行 back-channel 通知。
/// </summary>
public sealed class LogoutNotificationWorker : BackgroundService
{
    private readonly LogoutNotificationQueue _queue;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<LogoutNotificationWorker> _logger;

    /// <summary>构造函数。</summary>
    public LogoutNotificationWorker(
        LogoutNotificationQueue queue,
        IServiceScopeFactory scopeFactory,
        ILogger<LogoutNotificationWorker> logger)
    {
        _queue = queue;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var item in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var service = scope.ServiceProvider.GetRequiredService<ILogoutNotificationService>();
                await service.NotifyBackchannelAsync(item.TenantId, item.UserId, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "后台登出通知失败：TenantId={TenantId}, UserId={UserId}", item.TenantId, item.UserId);
            }
        }
    }
}
