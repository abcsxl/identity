using abcsxl.identity.Application.Abstractions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using static abcsxl.identity.www.Api.ApiEndpointExtensions;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 管理面 JSON API 端点（Minimal API 示例与健康检查）。
/// </summary>
public static class AdminApiEndpoints
{
    /// <summary>注册管理面 API 路由。</summary>
    public static RouteGroupBuilder MapAdminApiEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/api/health", () => Results.Ok(new { status = "ok" }))
            .AllowAnonymous();

        group.MapGet("/api/admin/tenants", async (IIdentityDirectory directory, CancellationToken cancellationToken) =>
        {
            var tenants = await directory.GetTenantsAsync(cancellationToken);
            return Results.Ok(tenants.Select(t => new
            {
                id = t.Id,
                tenantCode = t.Code,
                displayName = t.DisplayName,
                isEnabled = t.IsEnabled,
                createdAt = t.CreatedAt
            }));
        }).RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = IdentityConstants.ApplicationScheme });

        return group;
    }
}
