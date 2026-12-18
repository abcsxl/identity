using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 服务间用户接口（租户级）：供接入方业务服务按租户查询用户、注销与匿名化账号。
/// 仅允许携带本租户 service 渠道客户端签发、包含 identity:service-users scope 的访问令牌调用。
/// </summary>
public static class ServiceUserEndpoints
{
    /// <summary>注册服务间用户接口路由。</summary>
    public static RouteGroupBuilder MapServiceUserEndpoints(this RouteGroupBuilder group)
    {
        var users = group.MapGroup("/api/service/users");
        users.MapGet("/by-phone", ByPhoneAsync);
        users.MapGet("/by-email", ByEmailAsync);
        users.MapGet("/{userId:guid}", ByIdAsync);
        users.MapPost("/deactivate", DeactivateAsync);
        users.MapPost("/anonymize", AnonymizeAsync);
        return group;
    }

    /// <summary>按手机号查询租户内可用用户。</summary>
    private static async Task<IResult> ByPhoneAsync(
        HttpContext httpContext, string? phone,
        IIdentityDirectory directory, IUserManagementService userService, CancellationToken cancellationToken)
    {
        var auth = await AuthorizeAsync(httpContext, directory, cancellationToken);
        if (auth.Error is not null) return auth.Error;
        if (string.IsNullOrWhiteSpace(phone))
            return Results.BadRequest(new { code = "PHONE_REQUIRED", message = "phone 参数必填。" });
        var user = await userService.FindServiceUserByPhoneAsync(auth.TenantId, phone, cancellationToken);
        return user is null ? Results.NotFound() : Results.Ok(user);
    }

    /// <summary>按邮箱查询租户内可用用户。</summary>
    private static async Task<IResult> ByEmailAsync(
        HttpContext httpContext, string? email,
        IIdentityDirectory directory, IUserManagementService userService, CancellationToken cancellationToken)
    {
        var auth = await AuthorizeAsync(httpContext, directory, cancellationToken);
        if (auth.Error is not null) return auth.Error;
        if (string.IsNullOrWhiteSpace(email))
            return Results.BadRequest(new { code = "EMAIL_REQUIRED", message = "email 参数必填。" });
        var user = await userService.FindServiceUserByEmailAsync(auth.TenantId, email, cancellationToken);
        return user is null ? Results.NotFound() : Results.Ok(user);
    }

    /// <summary>按用户主键查询租户内可用用户。</summary>
    private static async Task<IResult> ByIdAsync(
        HttpContext httpContext, Guid userId,
        IIdentityDirectory directory, IUserManagementService userService, CancellationToken cancellationToken)
    {
        var auth = await AuthorizeAsync(httpContext, directory, cancellationToken);
        if (auth.Error is not null) return auth.Error;
        var user = await userService.FindServiceUserByIdAsync(auth.TenantId, userId, cancellationToken);
        return user is null ? Results.NotFound() : Results.Ok(user);
    }

    /// <summary>注销租户内用户：禁用并刷新安全戳。</summary>
    private static async Task<IResult> DeactivateAsync(
        HttpContext httpContext, ServiceUserSubjectRequest request,
        IIdentityDirectory directory, IUserManagementService userService, IAuditLogService auditLogService,
        CancellationToken cancellationToken)
    {
        var auth = await AuthorizeAsync(httpContext, directory, cancellationToken);
        if (auth.Error is not null) return auth.Error;
        if (!Guid.TryParse(request.Subject, out var userId))
            return Results.BadRequest(new { code = "SUBJECT_INVALID", message = "subject 必须为合法 GUID。" });
        try
        {
            await userService.DeactivateAsync(auth.TenantId, userId, cancellationToken);
            await auditLogService.WriteAsync(auth.TenantId, null, $"service:{auth.ClientId}",
                "service.user.deactivate", "user", userId.ToString(), "服务间注销用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>匿名化租户内用户：清空联系方式与展示信息。</summary>
    private static async Task<IResult> AnonymizeAsync(
        HttpContext httpContext, ServiceUserSubjectRequest request,
        IIdentityDirectory directory, IUserManagementService userService, IAuditLogService auditLogService,
        CancellationToken cancellationToken)
    {
        var auth = await AuthorizeAsync(httpContext, directory, cancellationToken);
        if (auth.Error is not null) return auth.Error;
        if (!Guid.TryParse(request.Subject, out var userId))
            return Results.BadRequest(new { code = "SUBJECT_INVALID", message = "subject 必须为合法 GUID。" });
        try
        {
            await userService.AnonymizeAsync(auth.TenantId, userId, cancellationToken);
            await auditLogService.WriteAsync(auth.TenantId, null, $"service:{auth.ClientId}",
                "service.user.anonymize", "user", userId.ToString(), "服务间匿名化用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>
    /// 校验服务令牌：必须为 client_credentials 签发的服务令牌，具备专用 scope，且令牌租户与路径租户一致。
    /// </summary>
    private static async Task<(Guid TenantId, string ClientId, IResult? Error)> AuthorizeAsync(
        HttpContext httpContext, IIdentityDirectory directory, CancellationToken cancellationToken)
    {
        var authResult = await httpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        var principal = authResult.Principal;
        if (!authResult.Succeeded || principal is null)
            return (Guid.Empty, string.Empty, Results.Unauthorized());

        var clientId = principal.FindFirstValue("client_id");
        var subject = principal.FindFirstValue(OpenIddictConstants.Claims.Subject);
        if (string.IsNullOrWhiteSpace(clientId) || !string.Equals(clientId, subject, StringComparison.Ordinal))
            return (Guid.Empty, string.Empty, Results.Problem("仅允许服务令牌调用。", statusCode: StatusCodes.Status403Forbidden));
        if (!principal.HasScope(ServiceUserScopes.Users))
            return (Guid.Empty, string.Empty, Results.Problem("服务令牌缺少访问用户接口所需的 scope。", statusCode: StatusCodes.Status403Forbidden));
        if (!Guid.TryParse(principal.FindFirstValue("tenant_id"), out var tokenTenantId) || tokenTenantId == Guid.Empty)
            return (Guid.Empty, string.Empty, Results.Problem("服务令牌缺少有效租户。", statusCode: StatusCodes.Status403Forbidden));

        if (httpContext.Items.TryGetValue("IdentityTenantId", out var pathTenantRaw) && pathTenantRaw is Guid pathTenantId && pathTenantId != tokenTenantId)
            return (Guid.Empty, string.Empty, Results.Problem("路径租户与令牌租户不一致。", statusCode: StatusCodes.Status403Forbidden));

        var tenants = await directory.GetTenantsAsync(cancellationToken);
        if (!tenants.Any(x => x.Id == tokenTenantId && x.IsEnabled))
            return (Guid.Empty, string.Empty, Results.Problem("租户不存在或已停用。", statusCode: StatusCodes.Status403Forbidden));

        return (tokenTenantId, clientId, null);
    }

    /// <summary>服务间注销/匿名化请求体。</summary>
    public sealed record ServiceUserSubjectRequest(string? Subject);
}
