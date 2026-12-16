using abcsxl.identity.Application.Auth.Extensions;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 账号生命周期事件发布器：遍历已注册处理器，单个处理器异常只记日志不阻断主流程。
/// </summary>
public sealed class AccountEventPublisher : IAccountEventPublisher
{
    private readonly IEnumerable<IAccountEventHandler> _handlers;
    private readonly ILogger<AccountEventPublisher> _logger;

    /// <summary>构造函数。</summary>
    public AccountEventPublisher(IEnumerable<IAccountEventHandler> handlers, ILogger<AccountEventPublisher> logger)
    {
        _handlers = handlers;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task PublishAsync(AccountEventType type, Guid tenantId, Guid? userId, Guid? relatedUserId = null, string? detail = null, CancellationToken cancellationToken = default)
    {
        var accountEvent = new AccountEvent(type, tenantId, userId, relatedUserId, detail, DateTime.UtcNow);
        foreach (var handler in _handlers)
        {
            try
            {
                await handler.HandleAsync(accountEvent, cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "账号事件处理器执行失败: Type={Type}, Handler={Handler}", type, handler.GetType().Name);
            }
        }
    }
}
