using System.Text.Json;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 管理面 Provider 场景配置 API（Minimal API）。
/// </summary>
public static class AdminProviderEndpoints
{
    /// <summary>注册管理面 Provider 配置路由。</summary>
    public static RouteGroupBuilder MapAdminProviderEndpoints(this RouteGroupBuilder group)
    {
        var providers = group.MapGroup("/api/admin/providers");

        providers.MapGet("/metadata", GetMetadataAsync);

        providers.MapGet("", ListAsync);
        providers.MapGet("/{scenarioKey}", GetAsync);
        providers.MapPut("/{scenarioKey}", SaveAsync);
        providers.MapPost("/{scenarioKey}/test", TestAsync);

        return group;
    }

    /// <summary>获取目标租户全部场景配置摘要及元数据。</summary>
    private static async Task<IResult> ListAsync(
        HttpContext httpContext,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IProviderConfigService configService,
        IProviderScenarioRegistry registry,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ProvidersView);
        if (permissionError is not null)
            return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;

        var configs = await configService.ListAsync(targetTenantId, cancellationToken);
        return Results.Ok(new
        {
            tenantId = targetTenantId,
            providers = registry.GetAll(),
            configs
        });
    }

    /// <summary>获取单个场景配置摘要。</summary>
    private static async Task<IResult> GetAsync(
        HttpContext httpContext,
        string scenarioKey,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IProviderConfigService configService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ProvidersView);
        if (permissionError is not null)
            return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;

        var config = await configService.GetAsync(targetTenantId, scenarioKey, cancellationToken);
        return config is null ? Results.NotFound() : Results.Ok(config);
    }

    /// <summary>保存单个场景配置（Secret 字段空白表示沿用已有值）。</summary>
    private static async Task<IResult> SaveAsync(
        HttpContext httpContext,
        string scenarioKey,
        ProviderConfigSaveRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IProviderConfigService configService,
        IAuditLogService auditLogService,
        IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return antiforgeryError;

        var tenantIdQuery = httpContext.Request.Query["tenantId"].FirstOrDefault();
        Guid? explicitTenantId = Guid.TryParse(tenantIdQuery, out var parsed) ? parsed : null;

        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, explicitTenantId, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ProvidersManage);
        if (permissionError is not null)
            return permissionError;
        var user = auth!.User!;
        var targetTenantId = auth.TargetTenant!.Id;

        var result = await configService.SaveAsync(targetTenantId, scenarioKey, request, cancellationToken);
        if (!result.Success)
            return Results.BadRequest(new { code = "PROVIDER_CONFIG_INVALID", message = result.Message, errors = result.Errors });

        await auditLogService.WriteAsync(targetTenantId, user!.Id, user.UserName, "provider.config.save", "provider_config", scenarioKey, $"保存场景配置，启用={result.Config?.IsEnabled}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
        return Results.Ok(new { tenantId = targetTenantId, config = result.Config, message = result.Message });
    }

    /// <summary>验证单个场景配置字段与 Secret 可解密性（不发起外部网络调用）。</summary>
    private static async Task<IResult> TestAsync(
        HttpContext httpContext,
        string scenarioKey,
        Guid? tenantId,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IProviderConfigService configService,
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
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ProvidersManage);
        if (permissionError is not null)
            return permissionError;
        var user = auth!.User!;
        var targetTenantId = auth.TargetTenant!.Id;

        var result = await configService.TestAsync(targetTenantId, scenarioKey, cancellationToken);
        await auditLogService.WriteAsync(targetTenantId, user!.Id, user.UserName, "provider.config.test", "provider_config", scenarioKey, $"测试配置，成功={result.Success}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
        return Results.Ok(new { success = result.Success, message = result.Message, errors = result.Errors });
    }

    /// <summary>获取 Provider 场景元数据（需登录且具备 Provider 查看权限）。</summary>
    private static async Task<IResult> GetMetadataAsync(
        HttpContext httpContext,
        IProviderScenarioRegistry registry,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, null, cancellationToken);
        if (error is not null)
            return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ProvidersView);
        if (permissionError is not null)
            return permissionError;
        return Results.Ok(registry.GetAll());
    }
}
