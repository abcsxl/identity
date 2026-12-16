using System.Security.Claims;
using com.abcsxl.identity.Application.Abstractions;
using com.abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace com.abcsxl.identity.www.Api;

/// <summary>
/// OIDC/OAuth2 协议端点（Minimal API）：授权、令牌、UserInfo、结束会话。
/// </summary>
public static class OidcEndpoints
{
    /// <summary>注册 OIDC 端点路由。</summary>
    public static RouteGroupBuilder MapOidcEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/connect/authorize", AuthorizeAsync);
        group.MapPost("/connect/token", ExchangeTokenAsync);
        group.MapGet("/connect/userinfo", UserInfoAsync);
        group.MapPost("/connect/userinfo", UserInfoAsync);
        group.MapGet("/connect/logout", LogoutAsync);
        group.MapPost("/connect/logout", LogoutAsync);
        return group;
    }

    /// <summary>授权端点：校验客户端租户与登录态，签发授权码。</summary>
    private static async Task<IResult> AuthorizeAsync(
        HttpContext httpContext,
        IIdentityDirectory directory,
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager)
    {
        var request = httpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("无法读取 OpenID Connect 请求。");

        if (string.IsNullOrEmpty(request.ClientId))
            return Results.BadRequest("缺少 client_id。");

        var tenantId = await directory.FindTenantIdByClientIdAsync(request.ClientId, httpContext.RequestAborted);
        if (!tenantId.HasValue)
            return Results.BadRequest("无效的 client_id。");

        var authResult = await httpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
        {
            var returnUrl = httpContext.Request.PathBase + httpContext.Request.Path + httpContext.Request.QueryString;
            return Results.Redirect($"/Account/Login?returnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        var userIdText = authResult.Principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (!Guid.TryParse(userIdText, out var userId))
            return ForbidAccessDenied("当前会话无效。");

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.TenantId != tenantId.Value)
            return ForbidAccessDenied("账号不可用或租户不匹配。");

        var principal = await signInManager.CreateUserPrincipalAsync(user);
        var identity = principal.Identities.First();

        var existingSubject = identity.FindFirst(Claims.Subject);
        if (existingSubject is not null)
            identity.RemoveClaim(existingSubject);
        identity.SetClaim(Claims.Subject, user.Id.ToString());
        identity.SetClaim("tenant_id", user.TenantId.ToString());
        identity.SetClaim(Claims.Name, user.DisplayName ?? user.UserName ?? string.Empty);
        identity.SetClaim(Claims.PreferredUsername, user.UserName ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(user.Email))
            identity.SetClaim(Claims.Email, user.Email);
        if (!string.IsNullOrWhiteSpace(user.PhoneNumber))
            identity.SetClaim("phone_number", user.PhoneNumber);

        var scopes = request.GetScopes().ToList();
        identity.SetScopes(scopes);
        identity.SetDestinations(GetDestinations);

        return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>令牌端点：处理授权码兑换与刷新令牌。</summary>
    private static async Task<IResult> ExchangeTokenAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager)
    {
        var request = httpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("无法读取 OpenID Connect 令牌请求。");

        var result = await httpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Principal is null)
            return ForbidServer(Errors.InvalidGrant, "授权码或刷新令牌无效。");

        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            return ForbidServer(Errors.UnsupportedGrantType, "当前仅支持 authorization_code 与 refresh_token。");

        var subject = result.Principal.FindFirstValue(Claims.Subject);
        if (!Guid.TryParse(subject, out var userId))
            return ForbidServer(Errors.InvalidGrant, "令牌主体无效。");

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled)
            return ForbidServer(Errors.InvalidGrant, "账号不可用。");

        var identity = new ClaimsIdentity(
            authenticationType: "com.abcsxl.identity",
            nameType: Claims.Name,
            roleType: Claims.Role);

        identity.SetClaim(Claims.Subject, user.Id.ToString());
        identity.SetClaim("tenant_id", user.TenantId.ToString());
        identity.SetClaim(Claims.Name, user.DisplayName ?? user.UserName ?? string.Empty);
        identity.SetClaim(Claims.PreferredUsername, user.UserName ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(user.Email))
            identity.SetClaim(Claims.Email, user.Email);
        if (!string.IsNullOrWhiteSpace(user.PhoneNumber))
            identity.SetClaim("phone_number", user.PhoneNumber);

        var roles = await userManager.GetRolesAsync(user);
        foreach (var role in roles)
            identity.AddClaim(new Claim(Claims.Role, role));

        var scopes = request.GetScopes().ToList();
        if (scopes.Count == 0)
            scopes = result.Principal.GetScopes().ToList();
        identity.SetScopes(scopes);
        identity.SetDestinations(GetDestinations);

        return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>UserInfo 端点：返回已授权 scope 对应用户信息。</summary>
    private static async Task<IResult> UserInfoAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager)
    {
        var result = await httpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Principal is null)
            return Results.Challenge(null, new List<string> { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme });

        var subject = result.Principal.FindFirstValue(Claims.Subject);
        if (!Guid.TryParse(subject, out var userId))
            return Results.Unauthorized();

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled)
            return Results.Unauthorized();

        var claims = new Dictionary<string, object?>
        {
            [Claims.Subject] = user.Id.ToString(),
            [Claims.PreferredUsername] = user.UserName,
            [Claims.Name] = user.DisplayName ?? user.UserName,
            ["tenant_id"] = user.TenantId.ToString()
        };

        if (result.Principal.HasScope(Scopes.Email) && !string.IsNullOrWhiteSpace(user.Email))
        {
            claims[Claims.Email] = user.Email;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }
        if (result.Principal.HasScope(Scopes.Phone) && !string.IsNullOrWhiteSpace(user.PhoneNumber))
            claims["phone_number"] = user.PhoneNumber;

        return Results.Json(claims);
    }

    /// <summary>结束会话端点：清理本服务登录 Cookie 并跳回注册的登出回调地址。</summary>
    private static async Task<IResult> LogoutAsync(HttpContext httpContext, IOpenIddictApplicationManager applicationManager)
    {
        await httpContext.SignOutAsync(IdentityConstants.ApplicationScheme);

        var request = httpContext.GetOpenIddictServerRequest();
        var postLogoutUri = request?.PostLogoutRedirectUri ?? httpContext.Request.Query["post_logout_redirect_uri"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(postLogoutUri))
        {
            var allowed = false;
            await foreach (var application in applicationManager.ListAsync(cancellationToken: httpContext.RequestAborted))
            {
                var uris = await applicationManager.GetPostLogoutRedirectUrisAsync(application, httpContext.RequestAborted);
                if (uris.Any(uri => string.Equals(uri, postLogoutUri, StringComparison.OrdinalIgnoreCase)))
                {
                    allowed = true;
                    break;
                }
            }
            if (allowed)
                return Results.Redirect(postLogoutUri);
        }

        return Results.Redirect("/Account/Login");
    }

    /// <summary>生成 OpenIddict 拒绝结果。</summary>
    private static IResult ForbidAccessDenied(string description)
    {
        return Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
            }),
            new List<string> { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme });
    }

    /// <summary>生成令牌端点错误拒绝结果。</summary>
    private static IResult ForbidServer(string error, string description)
    {
        return Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
            }),
            new List<string> { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme });
    }

    /// <summary>设置声明写入目标：身份令牌与访问令牌包含基础身份声明。</summary>
    private static IEnumerable<string> GetDestinations(Claim claim)
    {
        return claim.Type switch
        {
            Claims.Subject or Claims.Name or Claims.PreferredUsername or Claims.Email or Claims.Role or "tenant_id" or "phone_number" or "email_verified"
                => new[] { Destinations.AccessToken, Destinations.IdentityToken },
            _ => Array.Empty<string>()
        };
    }
}
