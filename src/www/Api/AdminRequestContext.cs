using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Http;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 管理面请求上下文解析：从 Cookie 登录态解析用户与目标租户，并强制租户隔离。
/// </summary>
internal static class AdminRequestContext
{
    /// <summary>
    /// 解析当前管理员用户与可操作的目标租户。
    /// 平台管理员（system 租户）可显式指定 tenantId；普通租户管理员只能操作自身租户。
    /// </summary>
    public static async Task<(ApplicationUser? User, Guid TenantId, IResult? Error)> ResolveAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        Guid? requestedTenantId,
        CancellationToken cancellationToken)
    {
        var authResult = await httpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
            authResult = await httpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
            return (null, Guid.Empty, Results.Unauthorized());

        var userIdText = authResult.Principal.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? authResult.Principal.FindFirstValue(OpenIddictConstants.Claims.Subject);
        if (!Guid.TryParse(userIdText, out var userId))
            return (null, Guid.Empty, Results.Unauthorized());

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.IsMerged)
            return (null, Guid.Empty, Results.Unauthorized());

        var isPlatformAdmin = await userManager.IsInRoleAsync(user, "platform_admin");
        var isTenantAdmin = await userManager.IsInRoleAsync(user, "tenant_admin");
        if (!isPlatformAdmin && !isTenantAdmin)
            return (user, Guid.Empty, Results.Problem("当前账号没有管理权限。", statusCode: StatusCodes.Status403Forbidden));

        var tenants = await directory.GetTenantsAsync(cancellationToken);
        var ownTenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
        if (ownTenant is null)
            return (user, Guid.Empty, Results.Problem("当前用户所属租户不存在。", statusCode: StatusCodes.Status403Forbidden));

        if (authResult.Principal.FindFirstValue("tenant_id") is { Length: > 0 } tokenTenantText &&
            Guid.TryParse(tokenTenantText, out var tokenTenantId) && tokenTenantId != user.TenantId)
            return (user, Guid.Empty, Results.Problem("令牌租户与用户租户不一致。", statusCode: StatusCodes.Status403Forbidden));

        // 租户级管理入口路径上下文（/tenants/{code}/...）：租户管理员只能操作路径租户；平台管理员默认路径租户，可显式指定其他租户。
        Guid? pathTenantId = httpContext.Items.TryGetValue("IdentityTenantId", out var pathTenantRaw) && pathTenantRaw is Guid pid ? pid : null;
        if (!isPlatformAdmin)
        {
            if (pathTenantId.HasValue && pathTenantId.Value != user.TenantId)
                return (user, Guid.Empty, Results.Problem("租户管理员只能操作本租户。", statusCode: StatusCodes.Status403Forbidden));
            if (requestedTenantId.HasValue && requestedTenantId.Value != user.TenantId)
                return (user, Guid.Empty, Results.Problem("租户管理员只能操作本租户。", statusCode: StatusCodes.Status403Forbidden));
            return (user, user.TenantId, null);
        }

        var targetTenantId = requestedTenantId ?? pathTenantId ?? user.TenantId;
        if (!tenants.Any(x => x.Id == targetTenantId))
            return (user, Guid.Empty, Results.Problem("目标租户不存在。", statusCode: StatusCodes.Status404NotFound));

        return (user, targetTenantId, null);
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
