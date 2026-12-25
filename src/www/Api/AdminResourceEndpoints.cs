using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Application.Auth.Users;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 租户资源管理 API：Client、Scope、User 的查询与维护（平台管理员可切租户，租户管理员仅本租户）。
/// </summary>
public static class AdminResourceEndpoints
{
    /// <summary>注册租户资源管理路由。</summary>
    public static RouteGroupBuilder MapAdminResourceEndpoints(this RouteGroupBuilder group)
    {
        var scopes = group.MapGroup("/api/tenant/scopes");
        scopes.MapGet("", ListScopesAsync);
        scopes.MapPost("", CreateScopeAsync);
        scopes.MapPut("/{name}", UpdateScopeAsync);
        scopes.MapDelete("/{name}", DeleteScopeAsync);

        var clients = group.MapGroup("/api/tenant/clients");
        clients.MapGet("", ListClientsAsync);
        clients.MapPost("", CreateClientAsync);
        clients.MapPut("/{clientId}", UpdateClientAsync);
        clients.MapDelete("/{clientId}", DeleteClientAsync);

        var users = group.MapGroup("/api/tenant/users");
        users.MapGet("", ListUsersAsync);
        users.MapGet("/{userId:guid}", GetUserAsync);
        users.MapPost("", CreateUserAsync);
        users.MapPut("/{userId:guid}", UpdateUserAsync);
        users.MapPost("/{userId:guid}/reset-password", ResetUserPasswordAsync);
        users.MapPost("/{userId:guid}/enabled", SetUserEnabledAsync);
        users.MapPost("/{userId:guid}/unlock", UnlockUserAsync);
        users.MapPost("/{userId:guid}/restore", RestoreUserAsync);
        users.MapDelete("/{userId:guid}", DeleteUserAsync);
        users.MapDelete("/{userId:guid}/permanent", HardDeleteUserAsync);

        var roles = group.MapGroup("/api/tenant/roles");
        roles.MapGet("", ListRolesAsync);
        roles.MapGet("/permissions", ListRolePermissionsAsync);
        roles.MapGet("/{roleId:guid}", GetRoleAsync);
        roles.MapPost("", CreateRoleAsync);
        roles.MapPut("/{roleId:guid}", UpdateRoleAsync);
        roles.MapDelete("/{roleId:guid}", DeleteRoleAsync);

        var profile = group.MapGroup("/api/tenant/profile");
        profile.MapGet("", GetTenantProfileAsync);
        profile.MapPut("", UpdateTenantProfileAsync);

        return group;
    }

    /// <summary>查询租户 Scope 列表。</summary>
    private static async Task<IResult> ListScopesAsync(
        HttpContext httpContext, Guid? tenantId, string? keyword, int? page, int? pageSize,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IScopeManagementService scopeService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ScopesView);
        if (permissionError is not null) return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;
        var result = await scopeService.ListAsync(targetTenantId, keyword, page ?? 1, pageSize ?? 200, cancellationToken);
        return Results.Ok(new { tenantId = targetTenantId, scopes = result.Items, page = result.Page, pageSize = result.PageSize, total = result.Total });
    }

    /// <summary>创建租户 Scope。</summary>
    private static async Task<IResult> CreateScopeAsync(
        HttpContext httpContext, Guid? tenantId, TenantScopeRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IScopeManagementService scopeService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.ScopesManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var scope = await scopeService.CreateAsync(guard.TenantId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "scope.create", "scope", scope.Name, $"创建 Scope {scope.Name}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Created($"/api/tenant/scopes/{scope.Name}", scope);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>更新租户 Scope。</summary>
    private static async Task<IResult> UpdateScopeAsync(
        HttpContext httpContext, string name, Guid? tenantId, TenantScopeRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IScopeManagementService scopeService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.ScopesManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var scope = await scopeService.UpdateAsync(guard.TenantId, name, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "scope.update", "scope", scope.Name, $"更新 Scope {scope.Name}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(scope);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>删除租户 Scope。</summary>
    private static async Task<IResult> DeleteScopeAsync(
        HttpContext httpContext, string name, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IScopeManagementService scopeService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.ScopesManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await scopeService.DeleteAsync(guard.TenantId, name, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "scope.delete", "scope", name, $"删除 Scope {name}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>查询租户客户端列表。</summary>
    private static async Task<IResult> ListClientsAsync(
        HttpContext httpContext, Guid? tenantId, string? keyword, int? page, int? pageSize,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IClientManagementService clientService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.ClientsView);
        if (permissionError is not null) return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;
        var result = await clientService.ListAsync(targetTenantId, keyword, page ?? 1, pageSize ?? 200, cancellationToken);
        return Results.Ok(new { tenantId = targetTenantId, clients = result.Items, page = result.Page, pageSize = result.PageSize, total = result.Total });
    }

    /// <summary>创建租户客户端。</summary>
    private static async Task<IResult> CreateClientAsync(
        HttpContext httpContext, Guid? tenantId, TenantClientRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IClientManagementService clientService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.ClientsManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var client = await clientService.CreateAsync(guard.TenantId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "client.create", "client", client.ClientId, $"创建客户端 {client.ClientId}（渠道 {client.Channel}）", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Created($"/api/tenant/clients/{client.ClientId}", client);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>更新租户客户端。</summary>
    private static async Task<IResult> UpdateClientAsync(
        HttpContext httpContext, string clientId, Guid? tenantId, TenantClientRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IClientManagementService clientService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.ClientsManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var client = await clientService.UpdateAsync(guard.TenantId, clientId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "client.update", "client", client.ClientId, $"更新客户端 {client.ClientId}（渠道 {client.Channel}）", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(client);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>删除租户客户端。</summary>
    private static async Task<IResult> DeleteClientAsync(
        HttpContext httpContext, string clientId, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IClientManagementService clientService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.ClientsManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await clientService.DeleteAsync(guard.TenantId, clientId, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "client.delete", "client", clientId, $"删除客户端 {clientId}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>查询租户用户列表。</summary>
    private static async Task<IResult> ListUsersAsync(
        HttpContext httpContext, Guid? tenantId, string? keyword, bool? includeDeleted, int? page, int? pageSize,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.UsersView);
        if (permissionError is not null) return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;
        // 默认每页 200 条，保持既有调用方（一次取全量）的行为不变。
        var result = await userService.ListAsync(targetTenantId, keyword, page ?? 1, pageSize ?? 200, cancellationToken, includeDeleted ?? false);
        return Results.Ok(new { tenantId = targetTenantId, users = result.Items, page = result.Page, pageSize = result.PageSize, total = result.Total });
    }

    /// <summary>查询单个租户用户。</summary>
    private static async Task<IResult> GetUserAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.UsersView);
        if (permissionError is not null) return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;
        var user = await userService.FindByIdAsync(targetTenantId, userId, cancellationToken);
        return user is null
            ? Results.Json(new { code = "USER_NOT_FOUND", message = "用户不存在。" }, statusCode: StatusCodes.Status404NotFound)
            : Results.Ok(user);
    }

    /// <summary>创建租户用户。</summary>
    private static async Task<IResult> CreateUserAsync(
        HttpContext httpContext, Guid? tenantId, CreateTenantUserRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        if (request.Roles is { Count: > 0 })
        {
            var roleError = AdminRequestContext.RequirePermission(guard.Auth, AdminPermissions.RolesManage, "分配角色需要角色管理权限。");
            if (roleError is not null) return roleError;
        }
        try
        {
            var user = await userService.CreateAsync(guard.TenantId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.create", "user", user.Id.ToString(), $"创建用户 {user.UserName}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Created($"/api/tenant/users/{user.Id}", user);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>更新租户用户资料（展示名、邮箱、手机号）。</summary>
    private static async Task<IResult> UpdateUserAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId, UpdateTenantUserRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        if (request.Roles is not null)
        {
            var roleError = AdminRequestContext.RequirePermission(guard.Auth, AdminPermissions.RolesManage, "分配角色需要角色管理权限。");
            if (roleError is not null) return roleError;
        }
        try
        {
            var user = await userService.UpdateAsync(guard.TenantId, userId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.update", "user", userId.ToString(), $"更新用户 {user.UserName}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(user);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>管理员重置租户用户密码。</summary>
    private static async Task<IResult> ResetUserPasswordAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId, ResetPasswordRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await userService.ResetPasswordAsync(guard.TenantId, userId, request.NewPassword ?? string.Empty, request.MustChangePassword, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.reset_password", "user", userId.ToString(), "重置用户密码", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>启用或禁用租户用户。</summary>
    private static async Task<IResult> SetUserEnabledAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId, SetEnabledRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await userService.SetEnabledAsync(guard.TenantId, userId, request.Enabled, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, request.Enabled ? "user.enable" : "user.disable", "user", userId.ToString(), request.Enabled ? "启用用户" : "禁用用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>解锁租户用户。</summary>
    private static async Task<IResult> UnlockUserAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await userService.UnlockAsync(guard.TenantId, userId, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.unlock", "user", userId.ToString(), "解锁用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>恢复软删除的租户用户。</summary>
    private static async Task<IResult> RestoreUserAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await userService.RestoreAsync(guard.TenantId, userId, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.restore", "user", userId.ToString(), "恢复用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>软删除租户用户。</summary>
    private static async Task<IResult> DeleteUserAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await userService.DeleteAsync(guard.TenantId, userId, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.delete", "user", userId.ToString(), "删除用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>彻底删除已软删除的租户用户。</summary>
    private static async Task<IResult> HardDeleteUserAsync(
        HttpContext httpContext, Guid userId, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, IUserManagementService userService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.UsersHardDelete, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await userService.HardDeleteAsync(guard.TenantId, userId, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "user.hard_delete", "user", userId.ToString(), "彻底删除用户", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>查询目标租户资料（品牌配置）。</summary>
    private static async Task<IResult> GetTenantProfileAsync(
        HttpContext httpContext, Guid? tenantId,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, ITenantProfileService profileService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.BrandView);
        if (permissionError is not null) return permissionError;
        var targetTenantId = auth!.TargetTenant!.Id;
        return Results.Ok(await profileService.GetAsync(targetTenantId, cancellationToken));
    }

    /// <summary>更新目标租户资料（品牌配置与图片），写入审计日志。</summary>
    private static async Task<IResult> UpdateTenantProfileAsync(
        HttpContext httpContext, Guid? tenantId, TenantProfileUpdateRequest request,
        UserManager<ApplicationUser> userManager, IIdentityDirectory directory, ITenantProfileService profileService,
        IAuditLogService auditLogService, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.BrandManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var profile = await profileService.UpdateAsync(guard.TenantId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "tenant.profile.update", "tenant_profile", guard.TenantId.ToString(), "更新租户品牌资料", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(profile);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>查询目标租户角色列表（普通租户关闭授权决策时隐藏业务角色）。</summary>
    private static async Task<IResult> ListRolesAsync(
        HttpContext httpContext, Guid? tenantId,
        IRoleManagementService roleService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.RolesView);
        if (permissionError is not null) return permissionError;
        var roles = await roleService.ListAsync(auth!.TargetTenant!.Id, cancellationToken);
        return Results.Ok(new { tenantId = auth.TargetTenant.Id, roles });
    }

    /// <summary>查询控制台可分配权限目录。</summary>
    private static async Task<IResult> ListRolePermissionsAsync(
        HttpContext httpContext, Guid? tenantId,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.RolesView);
        if (permissionError is not null) return permissionError;
        return Results.Ok(new { permissions = AdminPermissions.Catalog });
    }

    /// <summary>查询单个角色详情。</summary>
    private static async Task<IResult> GetRoleAsync(
        HttpContext httpContext, Guid roleId, Guid? tenantId,
        IRoleManagementService roleService,
        CancellationToken cancellationToken)
    {
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null) return error;
        var permissionError = AdminRequestContext.RequirePermission(auth!, AdminPermissions.RolesView);
        if (permissionError is not null) return permissionError;
        var role = await roleService.GetAsync(auth!.TargetTenant!.Id, roleId, cancellationToken);
        return role is null
            ? Results.Json(new { code = "ROLE_NOT_FOUND", message = "角色不存在。" }, statusCode: StatusCodes.Status404NotFound)
            : Results.Ok(role);
    }

    /// <summary>在目标租户内创建角色。</summary>
    private static async Task<IResult> CreateRoleAsync(
        HttpContext httpContext, Guid? tenantId, RoleCreateRequest request,
        IRoleManagementService roleService, IAuditLogService auditLogService, IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.RolesManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var role = await roleService.CreateAsync(guard.TenantId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "role.create", "role", role.Id.ToString(), $"创建角色 {role.Name}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Created($"/api/tenant/roles/{role.Id}", role);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>更新目标租户非系统角色。</summary>
    private static async Task<IResult> UpdateRoleAsync(
        HttpContext httpContext, Guid roleId, Guid? tenantId, RoleUpdateRequest request,
        IRoleManagementService roleService, IAuditLogService auditLogService, IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.RolesManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            var role = await roleService.UpdateAsync(guard.TenantId, roleId, request, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "role.update", "role", role.Id.ToString(), $"更新角色 {role.Name}", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(role);
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }

    /// <summary>删除目标租户非系统角色并解除用户关联。</summary>
    private static async Task<IResult> DeleteRoleAsync(
        HttpContext httpContext, Guid roleId, Guid? tenantId,
        IRoleManagementService roleService, IAuditLogService auditLogService, IAntiforgery antiforgery,
        CancellationToken cancellationToken)
    {
        var guard = await GuardAsync(httpContext, tenantId, AdminPermissions.RolesManage, antiforgery, cancellationToken);
        if (guard.Error is not null) return guard.Error;
        try
        {
            await roleService.DeleteAsync(guard.TenantId, roleId, cancellationToken);
            await auditLogService.WriteAsync(guard.TenantId, guard.User.Id, guard.User.UserName, "role.delete", "role", roleId.ToString(), "删除角色", AdminRequestContext.GetIpAddress(httpContext), cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex) { return ToError(ex); }
    }
    /// <summary>写操作公共守卫：校验 Antiforgery、解析目标租户与操作者并校验所需控制台权限。</summary>
    private static async Task<(AdminAuthorizationResult Auth, ApplicationUser User, Guid TenantId, IResult? Error)> GuardAsync(
        HttpContext httpContext, Guid? tenantId, string permission, IAntiforgery antiforgery, CancellationToken cancellationToken)
    {
        var antiforgeryError = await AdminRequestContext.ValidateAntiforgeryForRequestAsync(httpContext, antiforgery);
        if (antiforgeryError is not null)
            return (null!, null!, Guid.Empty, antiforgeryError);
        var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, tenantId, cancellationToken);
        if (error is not null)
            return (null!, null!, Guid.Empty, error);
        var permissionError = AdminRequestContext.RequirePermission(auth!, permission);
        if (permissionError is not null)
            return (auth!, null!, Guid.Empty, permissionError);
        return (auth!, auth!.User!, auth.TargetTenant!.Id, null);
    }

    /// <summary>认证业务异常转为统一 JSON 错误。</summary>
    private static IResult ToError(AuthOperationException ex) => Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);

    /// <summary>重置密码请求。</summary>
    public sealed record ResetPasswordRequest(string? NewPassword, bool MustChangePassword = true);

    /// <summary>启用/禁用请求。</summary>
    public sealed record SetEnabledRequest(bool Enabled);
}
