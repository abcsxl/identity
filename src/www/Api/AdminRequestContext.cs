using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Http;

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
            return (null, Guid.Empty, Results.Unauthorized());

        var userIdText = authResult.Principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (!Guid.TryParse(userIdText, out var userId))
            return (null, Guid.Empty, Results.Unauthorized());

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled)
            return (null, Guid.Empty, Results.Unauthorized());

        var tenants = await directory.GetTenantsAsync(cancellationToken);
        var ownTenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
        if (ownTenant is null)
            return (user, Guid.Empty, Results.Problem("当前用户所属租户不存在。", statusCode: StatusCodes.Status403Forbidden));

        var isPlatformAdmin = string.Equals(ownTenant.Realm, "system", StringComparison.OrdinalIgnoreCase);
        if (!isPlatformAdmin)
        {
            if (requestedTenantId.HasValue && requestedTenantId.Value != user.TenantId)
                return (user, Guid.Empty, Results.Problem("租户管理员只能操作本租户。", statusCode: StatusCodes.Status403Forbidden));
            return (user, user.TenantId, null);
        }

        var targetTenantId = requestedTenantId ?? user.TenantId;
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
}
