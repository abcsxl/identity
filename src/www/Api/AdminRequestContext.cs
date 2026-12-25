using System.Security.Claims;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 管理面请求上下文解析：从 Cookie 或 Bearer 登录态解析当前账号，经管理台授权服务解析目标租户与控制台权限。
/// </summary>
internal static class AdminRequestContext
{
    /// <summary>
    /// 解析当前管理台账号、目标租户与权限集合。
    /// 路由租户取自已解析的 IdentityTenantId 上下文；普通租户访问其他租户一律 403，平台账号可切换任意租户。
    /// </summary>
    public static async Task<(AdminAuthorizationResult? Auth, IResult? Error)> AuthorizeAsync(
        HttpContext httpContext,
        Guid? requestedTenantId,
        CancellationToken cancellationToken)
    {
        var userManager = httpContext.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();
        var authorizationService = httpContext.RequestServices.GetRequiredService<IAdminAuthorizationService>();

        var authResult = await httpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
            authResult = await httpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
            return (null, Results.Unauthorized());

        var userIdText = authResult.Principal.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? authResult.Principal.FindFirstValue(OpenIddictConstants.Claims.Subject);
        if (!Guid.TryParse(userIdText, out var userId))
            return (null, Results.Unauthorized());

        // 令牌租户声明必须与账号当前所属租户一致，防止旧令牌跨租户使用。
        var tokenUser = await userManager.FindByIdAsync(userId.ToString());
        if (tokenUser is null)
            return (null, Results.Unauthorized());
        if (authResult.Principal.FindFirstValue("tenant_id") is { Length: > 0 } tokenTenantText &&
            Guid.TryParse(tokenTenantText, out var tokenTenantId) && tokenTenantId != tokenUser.TenantId)
            return (null, Results.Problem("令牌租户与用户租户不一致。", statusCode: StatusCodes.Status403Forbidden));

        Guid? pathTenantId = httpContext.Items.TryGetValue("IdentityTenantId", out var pathTenantRaw) && pathTenantRaw is Guid pid ? pid : null;
        var result = await authorizationService.ResolveAsync(userId, pathTenantId, requestedTenantId, cancellationToken);
        return result.Status switch
        {
            AdminAuthorizationStatus.Ok => (result, null),
            AdminAuthorizationStatus.Unauthorized => (null, Results.Unauthorized()),
            AdminAuthorizationStatus.TenantNotFound => (null, Results.Problem("目标租户不存在。", statusCode: StatusCodes.Status404NotFound)),
            _ => (null, Results.Problem("当前账号没有管理权限或无权访问该租户。", statusCode: StatusCodes.Status403Forbidden))
        };
    }

    /// <summary>校验管理台权限编码，缺失时返回 403 统一错误。</summary>
    public static IResult? RequirePermission(AdminAuthorizationResult auth, string permission, string? message = null)
    {
        return auth.Permissions.Contains(permission)
            ? null
            : Results.Problem(message ?? $"当前账号缺少所需权限：{permission}。", statusCode: StatusCodes.Status403Forbidden);
    }

    /// <summary>校验管理面写请求的 Antiforgery Token。</summary>
    public static async Task<IResult?> ValidateAntiforgeryAsync(HttpContext httpContext, IAntiforgery antiforgery)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(httpContext);
            return null;
        }
        catch (AntiforgeryValidationException)
        {
            return Results.Problem("Antiforgery token 无效。", statusCode: StatusCodes.Status400BadRequest);
        }
    }

    /// <summary>Cookie 管理会话写请求校验 Antiforgery；Bearer 访问令牌请求免校验。</summary>
    public static async Task<IResult?> ValidateAntiforgeryForRequestAsync(HttpContext httpContext, IAntiforgery antiforgery)
    {
        var authorization = httpContext.Request.Headers.Authorization.ToString();
        if (authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return null;
        return await ValidateAntiforgeryAsync(httpContext, antiforgery);
    }

    /// <summary>读取请求来源 IP。</summary>
    public static string? GetIpAddress(HttpContext httpContext) => httpContext.Connection.RemoteIpAddress?.ToString();
}
