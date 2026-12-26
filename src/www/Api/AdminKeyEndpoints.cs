using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Keys;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 管理面租户密钥管理 API（Minimal API）：列表、生成/轮换、启用、禁用、删除。
/// </summary>
public static class AdminKeyEndpoints
{
    /// <summary>注册密钥管理路由。</summary>
    public static RouteGroupBuilder MapAdminKeyEndpoints(this RouteGroupBuilder group)
    {
        var keys = group.MapGroup("/api/admin/keys");
        keys.MapGet("", ListAsync);
        keys.MapPost("", GenerateAsync);
        keys.MapPost("/{kid}/activate", ActivateAsync);
        keys.MapPost("/{kid}/disable", DisableAsync);
        keys.MapDelete("/{kid}", DeleteAsync);
        keys.MapPost("/crypto/migrate", MigrateCryptoAsync);
        return group;
    }

    /// <summary>受保护运维入口：分批重包或重加密存量 Secret 密文，仅系统租户管理员可用并写审计日志。</summary>
    private static async Task<IResult> MigrateCryptoAsync(
        HttpContext httpContext,
        string? mode,
        int? batchSize,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ISecretMigrationService migrationService,
        IAuditLogService auditLogService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return antiforgeryError;
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.KeysManage);
        if (permissionError is not null)
            return permissionError;
        var user = auth!.User!;
        if (!string.Equals(auth.TargetTenant!.Code, "system", StringComparison.OrdinalIgnoreCase))
            return Results.Json(new { code = "FORBIDDEN", message = "仅系统租户管理员可执行 Secret 迁移。" }, statusCode: StatusCodes.Status403Forbidden);
        if (!Enum.TryParse<SecretMigrationMode>(mode, true, out var migrationMode))
            return Results.Json(new { code = "INVALID_MIGRATION_MODE", message = "mode 仅支持 rewrap 或 reencrypt。" }, statusCode: StatusCodes.Status400BadRequest);
        try
        {
            var report = await migrationService.MigrateAsync(migrationMode, batchSize ?? 100, cancellationToken);
            await auditLogService.WriteAsync(
                auth.TargetTenant.Id,
                user.Id,
                user.UserName,
                "security.secret.migrate",
                "security",
                migrationMode.ToString(),
                $"扫描 {report.Scanned}，迁移 {report.Migrated}，跳过 {report.Skipped}，失败 {report.Failed}",
                AdminRequestContext.GetIpAddress(httpContext),
                cancellationToken);
            return Results.Ok(report);
        }
        catch (ArgumentException ex)
        {
            return Results.Json(new { code = "INVALID_BATCH_SIZE", message = ex.Message }, statusCode: StatusCodes.Status400BadRequest);
        }
    }

    /// <summary>查询目标租户密钥列表（仅公开信息）。</summary>
    private static async Task<IResult> ListAsync(
        HttpContext httpContext,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantKeyService keyService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.KeysView);
        if (permissionError is not null)
            return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;
        try
        {
            var keys = await keyService.ListAsync(targetTenantId, cancellationToken);
            return Results.Ok(new { tenantId = targetTenantId, keys });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>生成新密钥并轮换为 Active。</summary>
    private static async Task<IResult> GenerateAsync(
        HttpContext httpContext,
        Guid? tenantId,
        GenerateKeyRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantKeyService keyService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return antiforgeryError;
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.KeysManage);
        if (permissionError is not null)
            return permissionError;
        var user = auth!.User!;
        var targetTenantId = auth.TargetTenant!.Id;
        if (!Enum.TryParse<TenantKeyPurpose>(request.Purpose, true, out var purpose))
            return Results.Json(new { code = "INVALID_KEY_PURPOSE", message = "purpose 仅支持 signing 或 encryption。" }, statusCode: StatusCodes.Status400BadRequest);
        try
        {
            var key = await keyService.GenerateAsync(targetTenantId, purpose, user!.Id, user.UserName, AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { tenantId = targetTenantId, key });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>将指定密钥设为 Active。</summary>
    private static async Task<IResult> ActivateAsync(
        HttpContext httpContext,
        string kid,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantKeyService keyService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        return await MutateAsync(httpContext, tenantId, kid, userManager, directory, keyService, antiforgery,
            async (user, targetTenantId, ip) => (TenantKeyInfo?)(await keyService.ActivateAsync(targetTenantId, kid, user.Id, user.UserName, ip, cancellationToken)), cancellationToken);
    }

    /// <summary>禁用指定密钥。</summary>
    private static async Task<IResult> DisableAsync(
        HttpContext httpContext,
        string kid,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantKeyService keyService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        return await MutateAsync(httpContext, tenantId, kid, userManager, directory, keyService, antiforgery,
            async (user, targetTenantId, ip) =>
            {
                await keyService.DisableAsync(targetTenantId, kid, user.Id, user.UserName, ip, cancellationToken);
                return null;
            }, cancellationToken);
    }

    /// <summary>删除指定密钥。</summary>
    private static async Task<IResult> DeleteAsync(
        HttpContext httpContext,
        string kid,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantKeyService keyService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        return await MutateAsync(httpContext, tenantId, kid, userManager, directory, keyService, antiforgery,
            async (user, targetTenantId, ip) =>
            {
                await keyService.DeleteAsync(targetTenantId, kid, user.Id, user.UserName, ip, cancellationToken);
                return null;
            }, cancellationToken);
    }

    /// <summary>密钥变更操作公共处理。</summary>
    private static async Task<IResult> MutateAsync(
        HttpContext httpContext,
        Guid? tenantId,
        string kid,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantKeyService keyService,
        IAntiforgery antiforgery,
        Func<ApplicationUser, Guid, string?, Task<TenantKeyInfo?>> action,
        CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return antiforgeryError;
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.KeysManage);
        if (permissionError is not null)
            return permissionError;
        var user = auth!.User!;
        var targetTenantId = auth.TargetTenant!.Id;
        try
        {
            var key = await action(user!, targetTenantId, AdminRequestContext.GetIpAddress(httpContext));
            return key is null
                ? Results.Ok(new { success = true })
                : Results.Ok(new { tenantId = targetTenantId, key });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>生成密钥请求。</summary>
    public sealed record GenerateKeyRequest(string? Purpose);
}
