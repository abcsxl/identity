using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.TenantManagement;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 管理面租户管理、租户设置与审计查询 API（Minimal API）。
/// </summary>
public static class AdminTenantEndpoints
{
    /// <summary>注册租户管理/设置/审计路由。</summary>
    public static RouteGroupBuilder MapAdminTenantEndpoints(this RouteGroupBuilder group)
    {
        var admin = group.MapGroup("/api/admin");
        admin.MapPost("/tenants", CreateTenantAsync);
        admin.MapPut("/tenants/{tenantId:guid}", UpdateTenantAsync);
        admin.MapGet("/audit", QueryAuditAsync);

        var settings = group.MapGroup("/api/tenant/settings");
        settings.MapGet("/{namespace}", GetSettingsAsync);
        settings.MapPut("/{namespace}", SaveSettingsAsync);
        settings.MapDelete("/{namespace}", DeleteSettingsAsync);

        return group;
    }

    /// <summary>平台管理员创建租户。</summary>
    private static async Task<IResult> CreateTenantAsync(
        HttpContext httpContext,
        TenantCreateRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantManagementService tenantManagementService,
        IAuditLogService auditLogService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return antiforgeryError;
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, null, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.TenantsManage);
        if (permissionError is not null)
            return permissionError;
        if (!auth!.IsPlatform)
            return Results.Problem("仅平台管理员可以创建租户。", statusCode: StatusCodes.Status403Forbidden);
        var user = auth.User!;

        try
        {
            var result = await tenantManagementService.CreateWithAdminAsync(request, cancellationToken);
            var tenant = result.Tenant;
            await auditLogService.WriteAsync(tenant.Id, user!.Id, user.UserName, "tenant.create", "tenant", tenant.Id.ToString(), $"创建租户 {tenant.Code} 并创建初始租户管理员 {result.AdminUserName}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Created($"/api/admin/tenants/{tenant.Id}", new { id = tenant.Id, tenantCode = tenant.Code, displayName = tenant.DisplayName, isEnabled = tenant.IsEnabled, adminUserId = result.AdminUserId, adminUserName = result.AdminUserName });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>平台管理员更新租户信息与启停状态。</summary>
    private static async Task<IResult> UpdateTenantAsync(
        HttpContext httpContext,
        Guid tenantId,
        UpdateTenantRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantManagementService tenantManagementService,
        IAuditLogService auditLogService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return antiforgeryError;
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, null, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.TenantsManage);
        if (permissionError is not null)
            return permissionError;
        if (!auth!.IsPlatform)
            return Results.Problem("仅平台管理员可以更新租户。", statusCode: StatusCodes.Status403Forbidden);
        var user = auth.User!;

        try
        {
            var tenant = await tenantManagementService.UpdateAsync(tenantId, request.DisplayName ?? string.Empty, request.Description, request.IsEnabled, cancellationToken);
            await auditLogService.WriteAsync(tenant.Id, user!.Id, user.UserName, "tenant.update", "tenant", tenant.Id.ToString(), $"更新租户 {tenant.Code}，启用={tenant.IsEnabled}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { id = tenant.Id, tenantCode = tenant.Code, displayName = tenant.DisplayName, isEnabled = tenant.IsEnabled });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>获取生效的租户设置与定义。</summary>
    private static async Task<IResult> GetSettingsAsync(
        HttpContext httpContext,
        string @namespace,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantSettingsService settingsService,
        ITenantSettingSchemaRegistry schemaRegistry,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        if (AdminPermissions.SettingNamespaces.Contains(@namespace.ToLowerInvariant()))
        {
            var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.SettingsNamespaceView(@namespace));
            if (permissionError is not null)
                return permissionError;
        }
        var targetTenantId = auth!.TargetTenant!.Id;
        try
        {
            var values = await settingsService.GetNamespaceAsync(targetTenantId, @namespace, cancellationToken);
            var overrides = await settingsService.GetTenantOverridesAsync(targetTenantId, @namespace, cancellationToken);
            return Results.Ok(new
            {
                tenantId = targetTenantId,
                @namespace,
                values,
                overrides,
                definitions = schemaRegistry.GetNamespace(@namespace)
            });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>保存租户设置命名空间（全量校验，空值删除覆盖）。</summary>
    private static async Task<IResult> SaveSettingsAsync(
        HttpContext httpContext,
        string @namespace,
        Guid? tenantId,
        Dictionary<string, string?> values,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantSettingsService settingsService,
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
        if (AdminPermissions.SettingNamespaces.Contains(@namespace.ToLowerInvariant()))
        {
            var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.SettingsNamespaceManage(@namespace));
            if (permissionError is not null)
                return permissionError;
        }
        var user = auth!.User!;
        var targetTenantId = auth.TargetTenant!.Id;
        try
        {
            var effective = await settingsService.SaveNamespaceAsync(targetTenantId, @namespace, values, cancellationToken);
            await auditLogService.WriteAsync(targetTenantId, user!.Id, user.UserName, "tenant.setting.update", "tenant_setting", @namespace, $"更新配置命名空间 {@namespace}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { tenantId = targetTenantId, @namespace, values = effective });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>删除租户设置命名空间覆盖值，回退平台/内置默认。</summary>
    private static async Task<IResult> DeleteSettingsAsync(
        HttpContext httpContext,
        string @namespace,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ITenantSettingsService settingsService,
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
        if (AdminPermissions.SettingNamespaces.Contains(@namespace.ToLowerInvariant()))
        {
            var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.SettingsNamespaceManage(@namespace));
            if (permissionError is not null)
                return permissionError;
        }
        var user = auth!.User!;
        var targetTenantId = auth.TargetTenant!.Id;
        try
        {
            var effective = await settingsService.DeleteNamespaceAsync(targetTenantId, @namespace, cancellationToken);
            await auditLogService.WriteAsync(targetTenantId, user!.Id, user.UserName, "tenant.setting.reset", "tenant_setting", @namespace, $"重置配置命名空间 {@namespace}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { tenantId = targetTenantId, @namespace, values = effective });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>查询审计日志；平台管理员可查全部，租户管理员仅本租户。</summary>
    private static async Task<IResult> QueryAuditAsync(
        HttpContext httpContext,
        Guid? tenantId,
        string? action,
        int? take,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IAuditLogService auditLogService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.AuditView);
        if (permissionError is not null)
            return permissionError;
        Guid? queryTenantId;
        if (auth!.IsPlatform)
            queryTenantId = tenantId.HasValue ? auth.TargetTenant!.Id : null;
        else
            queryTenantId = auth.TargetTenant!.Id;

        var logs = await auditLogService.QueryAsync(queryTenantId, action, take ?? 100, cancellationToken);
        return Results.Ok(logs);
    }

    /// <summary>更新租户请求。</summary>
    public sealed record UpdateTenantRequest(string? DisplayName, string? Description, bool IsEnabled);
}
