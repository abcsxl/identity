namespace abcsxl.identity.Application.Auth.Accounts;

/// <summary>
/// 手机号绑定/换绑结果。
/// </summary>
public sealed class PhoneOperationResult
{
    /// <summary>是否成功。</summary>
    public bool Success { get; init; }

    /// <summary>结果类型（bound/unchanged 等）。</summary>
    public string ResultType { get; init; } = string.Empty;

    /// <summary>当前手机号（归一化后）。</summary>
    public string? PhoneNumber { get; init; }

    /// <summary>是否触发了凭证刷新令牌失效（安全戳更新）。</summary>
    public bool SessionsRevoked { get; init; }
}

/// <summary>
/// 第三方登录绑定结果。
/// </summary>
public sealed class SocialBindResult
{
    /// <summary>是否成功。</summary>
    public bool Success { get; init; }

    /// <summary>场景标识。</summary>
    public string ScenarioKey { get; init; } = string.Empty;

    /// <summary>是否发生了空号吸收合并。</summary>
    public bool Merged { get; init; }

    /// <summary>被吸收的源账号主键；未合并时为 null。</summary>
    public Guid? MergedAuthUserId { get; init; }

    /// <summary>提示消息。</summary>
    public string Message { get; init; } = string.Empty;
}

/// <summary>
/// 账号登录方式 DTO。
/// </summary>
public sealed class AccountLoginInfo
{
    /// <summary>登录方式类型：phone 或社交场景 key。</summary>
    public string Provider { get; init; } = string.Empty;

    /// <summary>展示名称。</summary>
    public string DisplayName { get; init; } = string.Empty;
}

/// <summary>
/// 当前账号已绑定登录方式列表。
/// </summary>
public sealed class AccountLoginsResult
{
    /// <summary>已绑定手机号（E.164），未绑定为 null。</summary>
    public string? PhoneNumber { get; init; }

    /// <summary>登录方式列表。</summary>
    public IReadOnlyList<AccountLoginInfo> Logins { get; init; } = Array.Empty<AccountLoginInfo>();
}

/// <summary>
/// 账号凭据服务：绑定/换绑手机号、绑定/解绑第三方、查询登录方式与空号吸收。
/// </summary>
public interface IAccountService
{
    /// <summary>为当前账号绑定手机号。</summary>
    Task<PhoneOperationResult> BindPhoneAsync(Guid tenantId, Guid userId, string phoneNumber, string code, CancellationToken cancellationToken = default);

    /// <summary>换绑当前账号手机号（旧号与新号双验证码；可选第三方身份替代旧号验证）。</summary>
    Task<PhoneOperationResult> ChangePhoneAsync(Guid tenantId, Guid userId, string newPhoneNumber, string oldCode, string newCode, string? verifyScenarioKey = null, string? verifyCode = null, CancellationToken cancellationToken = default);

    /// <summary>为当前登录账号绑定第三方身份；若外部身份属于可吸收空号则吸收合并。</summary>
    Task<SocialBindResult> BindSocialAsync(Guid tenantId, Guid userId, string scenarioKey, string code, CancellationToken cancellationToken = default);

    /// <summary>解绑第三方身份；必须保留至少一种可用登录凭据。</summary>
    Task UnbindSocialAsync(Guid tenantId, Guid userId, string scenarioKey, CancellationToken cancellationToken = default);

    /// <summary>查询当前账号已绑定登录方式。</summary>
    Task<AccountLoginsResult> GetLoginsAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);
}
