using System.Security.Claims;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.Application.Auth.Extensions;

/// <summary>
/// Provider 场景元数据扩展点：部署方/插件注册额外场景元数据，无需修改核心目录。
/// </summary>
public interface IProviderScenarioMetadataProvider
{
    /// <summary>返回额外 Provider 场景元数据。</summary>
    IReadOnlyList<ProviderScenarioMetadata> GetScenarios();
}

/// <summary>
/// 配置命名空间扩展点：部署方/插件注册额外租户配置项定义。
/// </summary>
public interface IConfigSchemaProvider
{
    /// <summary>返回额外配置项定义。</summary>
    IReadOnlyList<TenantSettingDefinition> GetDefinitions();
}

/// <summary>
/// 账号生命周期事件类型。
/// </summary>
public enum AccountEventType
{
    /// <summary>登录成功。</summary>
    LoginSucceeded = 1,
    /// <summary>登录失败。</summary>
    LoginFailed = 2,
    /// <summary>绑定手机号。</summary>
    PhoneBound = 3,
    /// <summary>换绑手机号。</summary>
    PhoneChanged = 4,
    /// <summary>绑定第三方身份。</summary>
    SocialBound = 5,
    /// <summary>空号吸收合并。</summary>
    SocialMerged = 6,
    /// <summary>解绑第三方身份。</summary>
    SocialUnbound = 7,
    /// <summary>账号被禁用。</summary>
    UserDisabled = 8,
    /// <summary>令牌/会话被吊销。</summary>
    TokenRevoked = 9,
    /// <summary>密码修改。</summary>
    PasswordChanged = 10
}

/// <summary>
/// 账号生命周期事件载荷，供部署方扩展订阅（如通知业务系统迁移数据）。
/// </summary>
public sealed record AccountEvent(
    AccountEventType Type,
    Guid TenantId,
    Guid? UserId,
    Guid? RelatedUserId,
    string? Detail,
    DateTime OccurredAtUtc);

/// <summary>
/// 账号事件订阅扩展点：部署方实现后由服务在关键生命周期节点调用。
/// </summary>
public interface IAccountEventHandler
{
    /// <summary>处理账号事件；单个处理器异常不会阻断主流程。</summary>
    Task HandleAsync(AccountEvent accountEvent, CancellationToken cancellationToken = default);
}

/// <summary>
/// 账号事件发布服务。
/// </summary>
public interface IAccountEventPublisher
{
    /// <summary>发布账号生命周期事件到全部已注册处理器。</summary>
    Task PublishAsync(AccountEventType type, Guid tenantId, Guid? userId, Guid? relatedUserId = null, string? detail = null, CancellationToken cancellationToken = default);
}

/// <summary>
/// Claim 扩展上下文。
/// </summary>
public sealed record ClaimExtensionContext(Guid TenantId, Guid UserId, ApplicationUser User);

/// <summary>
/// Token Claim 扩展点：在签发令牌时按租户/用户追加自定义声明。
/// </summary>
public interface IClaimExtension
{
    /// <summary>返回追加的声明集合。</summary>
    Task<IEnumerable<Claim>> GetClaimsAsync(ClaimExtensionContext context, CancellationToken cancellationToken = default);
}
