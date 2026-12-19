namespace abcsxl.identity.Application.Auth.Sessions;

/// <summary>用户的一个 OIDC 会话（按授权分组，代表一次登录/授权）。</summary>
public sealed class UserSessionInfo
{
    /// <summary>授权标识（用于吊销）。</summary>
    public string AuthorizationId { get; init; } = string.Empty;
    /// <summary>客户端标识。</summary>
    public string ClientId { get; init; } = string.Empty;
    /// <summary>会话创建时间。</summary>
    public DateTimeOffset? CreatedAt { get; init; }
    /// <summary>会话过期时间。</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
}

/// <summary>
/// 用户会话管理：列出当前有效的授权会话，支持单个或全部吊销。
/// 吊销刷新令牌并刷新安全戳，使旧刷新令牌无法继续换取令牌（访问令牌到期前仍有效）。
/// </summary>
public interface IUserSessionService
{
    /// <summary>列出用户当前有效的会话。</summary>
    Task<IReadOnlyList<UserSessionInfo>> ListAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>吊销指定授权会话，返回是否找到并处理。</summary>
    Task<bool> RevokeAsync(Guid userId, string authorizationId, CancellationToken cancellationToken = default);

    /// <summary>吊销用户全部会话并刷新安全戳。</summary>
    Task RevokeAllAsync(Guid userId, CancellationToken cancellationToken = default);
}
