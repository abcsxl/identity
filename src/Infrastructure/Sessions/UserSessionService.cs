using abcsxl.identity.Application.Auth.Sessions;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;

namespace abcsxl.identity.Infrastructure.Sessions;

/// <summary>
/// 基于 OpenIddict 令牌的会话管理：以 refresh token 的授权分组作为一次会话，
/// 吊销时撤销对应令牌并刷新安全戳。
/// </summary>
public sealed class UserSessionService : IUserSessionService
{
    private readonly IOpenIddictTokenManager _tokenManager;
    private readonly IOpenIddictApplicationManager _applicationManager;
    private readonly UserManager<ApplicationUser> _userManager;

    /// <summary>构造函数。</summary>
    public UserSessionService(
        IOpenIddictTokenManager tokenManager,
        IOpenIddictApplicationManager applicationManager,
        UserManager<ApplicationUser> userManager)
    {
        _tokenManager = tokenManager;
        _applicationManager = applicationManager;
        _userManager = userManager;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<UserSessionInfo>> ListAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var sessions = new Dictionary<string, UserSessionInfo>(StringComparer.Ordinal);
        await foreach (var token in _tokenManager.FindBySubjectAsync(userId.ToString(), cancellationToken))
        {
            if (!await IsActiveRefreshTokenAsync(token, cancellationToken))
                continue;
            var authorizationId = await _tokenManager.GetAuthorizationIdAsync(token, cancellationToken) ?? string.Empty;
            if (authorizationId.Length == 0)
                continue;
            var clientId = await ResolveClientIdAsync(token, cancellationToken);
            var created = await _tokenManager.GetCreationDateAsync(token, cancellationToken);
            var expires = await _tokenManager.GetExpirationDateAsync(token, cancellationToken);
            if (sessions.TryGetValue(authorizationId, out var existing))
            {
                // 同一授权下有多枚令牌：保留最早的创建时间与最晚的过期时间。
                if (created < existing.CreatedAt)
                    sessions[authorizationId] = new UserSessionInfo { AuthorizationId = authorizationId, ClientId = existing.ClientId, CreatedAt = created, ExpiresAt = existing.ExpiresAt };
                if (expires > existing.ExpiresAt)
                    sessions[authorizationId] = new UserSessionInfo { AuthorizationId = authorizationId, ClientId = existing.ClientId, CreatedAt = sessions[authorizationId].CreatedAt, ExpiresAt = expires };
            }
            else
            {
                sessions[authorizationId] = new UserSessionInfo
                {
                    AuthorizationId = authorizationId,
                    ClientId = clientId,
                    CreatedAt = created,
                    ExpiresAt = expires
                };
            }
        }
        return sessions.Values.OrderByDescending(x => x.CreatedAt).ToList();
    }

    /// <inheritdoc />
    public async Task<bool> RevokeAsync(Guid userId, string authorizationId, CancellationToken cancellationToken = default)
    {
        var found = false;
        await foreach (var token in _tokenManager.FindBySubjectAsync(userId.ToString(), cancellationToken))
        {
            var tokenAuthorizationId = await _tokenManager.GetAuthorizationIdAsync(token, cancellationToken) ?? string.Empty;
            if (!string.Equals(tokenAuthorizationId, authorizationId, StringComparison.Ordinal))
                continue;
            if (await _tokenManager.TryRevokeAsync(token, cancellationToken))
                found = true;
        }
        if (found)
        {
            var user = await _userManager.FindByIdAsync(userId.ToString());
            if (user is not null)
                await _userManager.UpdateSecurityStampAsync(user);
        }
        return found;
    }

    /// <inheritdoc />
    public async Task RevokeAllAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        await foreach (var token in _tokenManager.FindBySubjectAsync(userId.ToString(), cancellationToken))
            await _tokenManager.TryRevokeAsync(token, cancellationToken);

        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user is not null)
            await _userManager.UpdateSecurityStampAsync(user);
    }

    /// <summary>仅保留有效状态的 refresh token（存储中的 Type 可能是完整 URN）。</summary>
    private async Task<bool> IsActiveRefreshTokenAsync(object token, CancellationToken cancellationToken)
    {
        var type = await _tokenManager.GetTypeAsync(token, cancellationToken);
        var status = await _tokenManager.GetStatusAsync(token, cancellationToken);
        return type is not null
            && type.EndsWith("refresh_token", StringComparison.Ordinal)
            && string.Equals(status, OpenIddictConstants.Statuses.Valid, StringComparison.Ordinal);
    }

    /// <summary>解析令牌所属客户端标识。</summary>
    private async Task<string> ResolveClientIdAsync(object token, CancellationToken cancellationToken)
    {
        var applicationId = await _tokenManager.GetApplicationIdAsync(token, cancellationToken);
        if (string.IsNullOrEmpty(applicationId))
            return string.Empty;
        var application = await _applicationManager.FindByIdAsync(applicationId, cancellationToken);
        return application is null ? string.Empty : await _applicationManager.GetClientIdAsync(application, cancellationToken) ?? string.Empty;
    }
}
