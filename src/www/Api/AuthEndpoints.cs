using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Accounts;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 统一认证 API 端点（Minimal API）：短信发码、账号凭据绑定/换绑/解绑、登录方式查询。
/// 登录类 JSON 端点由 AuthApiAdapterMiddleware 适配到 OpenIddict 令牌端点。
/// </summary>
public static class AuthEndpoints
{
    /// <summary>注册认证 API 路由。</summary>
    public static RouteGroupBuilder MapAuthEndpoints(this RouteGroupBuilder group)
    {
        group.MapPost("/api/auth/sms/send-code", SendSmsCodeAsync);
        group.MapGet("/api/account/me/logins", GetLoginsAsync);
        group.MapPost("/api/account/me/phone", BindOrChangePhoneAsync);
        group.MapPost("/api/auth/social/{scenario}/bind", BindSocialAsync);
        group.MapDelete("/api/account/me/social/{scenario}", UnbindSocialAsync);
        return group;
    }

    /// <summary>发送短信验证码。</summary>
    private static async Task<IResult> SendSmsCodeAsync(
        SendSmsCodeRequest request,
        IIdentityDirectory directory,
        ISmsCodeService smsCodeService,
        CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(request.ClientId))
                return Results.Json(new { code = "INVALID_CLIENT", message = "缺少 clientId。" }, statusCode: StatusCodes.Status400BadRequest);
            var tenantId = await directory.FindTenantIdByClientIdAsync(request.ClientId, cancellationToken);
            if (!tenantId.HasValue)
                return Results.Json(new { code = "INVALID_CLIENT", message = "客户端未绑定租户。" }, statusCode: StatusCodes.Status400BadRequest);
            if (string.IsNullOrWhiteSpace(request.Phone))
                return Results.Json(new { code = "PHONE_INVALID", message = "手机号格式无效。" }, statusCode: StatusCodes.Status400BadRequest);

            var purpose = ParsePurpose(request.Purpose);
            var expiresIn = await smsCodeService.SendCodeAsync(tenantId.Value, request.Phone, purpose, cancellationToken);
            return Results.Ok(new { success = true, purpose = PurposeName(purpose), expiresInSeconds = expiresIn });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>查询当前账号已绑定登录方式。</summary>
    private static async Task<IResult> GetLoginsAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var logins = await accountService.GetLoginsAsync(user.TenantId, user.Id, cancellationToken);
            return Results.Ok(new
            {
                phoneNumber = logins.PhoneNumber,
                phoneBound = !string.IsNullOrWhiteSpace(logins.PhoneNumber),
                logins = logins.Logins.Select(x => new { provider = x.Provider, displayName = x.DisplayName })
            });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>绑定或换绑当前账号手机号。</summary>
    private static async Task<IResult> BindOrChangePhoneAsync(
        HttpContext httpContext,
        PhoneRequest request,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var mode = string.IsNullOrWhiteSpace(request.Mode) ? "bind" : request.Mode.Trim().ToLowerInvariant();
            if (mode == "bind")
            {
                var result = await accountService.BindPhoneAsync(user.TenantId, user.Id, request.Phone ?? string.Empty, request.Code ?? string.Empty, cancellationToken);
                return Results.Ok(new { success = result.Success, resultType = result.ResultType, phoneNumber = result.PhoneNumber, sessionsRevoked = result.SessionsRevoked });
            }
            if (mode == "change")
            {
                var result = await accountService.ChangePhoneAsync(
                    user.TenantId,
                    user.Id,
                    request.Phone ?? string.Empty,
                    request.OldCode ?? string.Empty,
                    request.NewCode ?? request.Code ?? string.Empty,
                    cancellationToken);
                return Results.Ok(new { success = result.Success, resultType = result.ResultType, phoneNumber = result.PhoneNumber, sessionsRevoked = result.SessionsRevoked });
            }
            return Results.Json(new { code = "INVALID_MODE", message = "mode 仅支持 bind 或 change。" }, statusCode: StatusCodes.Status400BadRequest);
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>为当前登录账号绑定第三方身份（必要时吸收空号）。</summary>
    private static async Task<IResult> BindSocialAsync(
        HttpContext httpContext,
        string scenario,
        SocialBindRequest request,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var result = await accountService.BindSocialAsync(user.TenantId, user.Id, scenario, request.Code ?? string.Empty, cancellationToken);
            return Results.Ok(new
            {
                success = result.Success,
                scenarioKey = result.ScenarioKey,
                merged = result.Merged,
                mergedAuthUserId = result.MergedAuthUserId,
                message = result.Message
            });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
        catch (Application.Auth.Providers.ExternalAuthException ex)
        {
            return Results.Json(new { code = MapExternalError(ex.Error), message = ex.Message }, statusCode: ex.Error == Application.Auth.Providers.ExternalAuthError.UpstreamError ? StatusCodes.Status502BadGateway : StatusCodes.Status400BadRequest);
        }
    }

    /// <summary>解绑当前账号第三方身份。</summary>
    private static async Task<IResult> UnbindSocialAsync(
        HttpContext httpContext,
        string scenario,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            await accountService.UnbindSocialAsync(user.TenantId, user.Id, scenario, cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>校验 Bearer access_token 并加载当前用户。</summary>
    private static async Task<ApplicationUser?> GetCurrentUserAsync(HttpContext httpContext, UserManager<ApplicationUser> userManager, CancellationToken cancellationToken)
    {
        var authResult = await httpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
            return null;
        var subject = authResult.Principal.FindFirstValue(OpenIddictConstants.Claims.Subject);
        if (!Guid.TryParse(subject, out var userId))
            return null;
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.IsMerged)
            return null;
        var tokenTenant = authResult.Principal.FindFirstValue("tenant_id");
        if (!string.IsNullOrWhiteSpace(tokenTenant) && Guid.TryParse(tokenTenant, out var tenantId) && tenantId != user.TenantId)
            return null;
        return user;
    }

    /// <summary>解析短信用途字符串。</summary>
    private static SmsPurpose ParsePurpose(string? purpose)
    {
        return (purpose ?? "login").Trim().ToLowerInvariant() switch
        {
            "login" => SmsPurpose.Login,
            "bind" => SmsPurpose.Bind,
            "change_old" or "changeold" => SmsPurpose.ChangeOld,
            "change_new" or "changenew" => SmsPurpose.ChangeNew,
            _ => throw new AuthOperationException("INVALID_PURPOSE", "不支持的验证码用途。")
        };
    }

    /// <summary>把验证码用途转回对外字符串。</summary>
    private static string PurposeName(SmsPurpose purpose) => purpose switch
    {
        SmsPurpose.Login => "login",
        SmsPurpose.Bind => "bind",
        SmsPurpose.ChangeOld => "change_old",
        SmsPurpose.ChangeNew => "change_new",
        _ => purpose.ToString().ToLowerInvariant()
    };

    /// <summary>映射外部平台错误码。</summary>
    private static string MapExternalError(Application.Auth.Providers.ExternalAuthError error)
    {
        return error switch
        {
            Application.Auth.Providers.ExternalAuthError.NotConfigured => "PROVIDER_NOT_CONFIGURED",
            Application.Auth.Providers.ExternalAuthError.InvalidConfiguration => "PROVIDER_INVALID_CONFIG",
            Application.Auth.Providers.ExternalAuthError.CapabilityUnsupported => "PROVIDER_CAPABILITY_UNSUPPORTED",
            Application.Auth.Providers.ExternalAuthError.ScenarioUnsupported => "PROVIDER_NOT_SUPPORTED",
            Application.Auth.Providers.ExternalAuthError.InvalidCode => "SOCIAL_INVALID_CODE",
            _ => "PROVIDER_UPSTREAM_ERROR"
        };
    }

    /// <summary>短信发送请求。</summary>
    public sealed record SendSmsCodeRequest(string? ClientId, string? Phone, string? Purpose);

    /// <summary>手机号绑定/换绑请求。</summary>
    public sealed record PhoneRequest(string? Mode, string? Phone, string? Code, string? OldCode, string? NewCode);

    /// <summary>第三方绑定请求。</summary>
    public sealed record SocialBindRequest(string? Code);
}
