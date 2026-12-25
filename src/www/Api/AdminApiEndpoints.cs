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

        // 轻量运行指标：Prometheus 文本格式，供集群内抓取；不引入额外依赖。
        // 配置 Metrics:Token 后要求 Authorization: Bearer <token>，避免公网匿名读取。
        group.MapGet("/metrics", (HttpContext context, IConfiguration configuration) =>
        {
            var requiredToken = configuration["Metrics:Token"];
            if (!string.IsNullOrWhiteSpace(requiredToken))
            {
                var provided = context.Request.Headers.Authorization.ToString();
                if (!string.Equals(provided, $"Bearer {requiredToken}", StringComparison.Ordinal))
                    return Results.Unauthorized();
            }
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var lines = new[]
            {
                "# TYPE identity_uptime_seconds gauge",
                $"identity_uptime_seconds {Environment.TickCount64 / 1000}",
                "# TYPE identity_working_set_bytes gauge",
                $"identity_working_set_bytes {process.WorkingSet64}",
                "# TYPE identity_gc_heap_bytes gauge",
                $"identity_gc_heap_bytes {GC.GetTotalMemory(false)}",
                "# TYPE identity_thread_pool_threads gauge",
                $"identity_thread_pool_threads {ThreadPool.ThreadCount}",
                "# TYPE identity_gen0_collections counter",
                $"identity_gen0_collections {GC.CollectionCount(0)}",
                "# TYPE identity_gen1_collections counter",
                $"identity_gen1_collections {GC.CollectionCount(1)}",
                "# TYPE identity_gen2_collections counter",
                $"identity_gen2_collections {GC.CollectionCount(2)}"
            };
            return Results.Text(string.Join('\n', lines) + "\n", "text/plain; version=0.0.4");
        }).AllowAnonymous();

        group.MapGet("/api/admin/tenants", async (HttpContext httpContext, CancellationToken cancellationToken) =>
        {
            var (auth, error) = await AdminRequestContext.AuthorizeAsync(httpContext, null, cancellationToken);
            if (error is not null)
                return error;
            var permissionError = AdminRequestContext.RequirePermission(auth!, abcsxl.identity.Application.Auth.Roles.AdminPermissions.TenantsView);
            if (permissionError is not null)
                return permissionError;
            if (!auth!.IsPlatform)
                return Results.Problem("仅平台控制台可查看租户列表。", statusCode: StatusCodes.Status403Forbidden);
            return Results.Ok(auth.VisibleTenants.Select(t => new
            {
                id = t.Id,
                tenantCode = t.Code,
                displayName = t.DisplayName,
                isEnabled = t.IsEnabled,
                createdAt = t.CreatedAt
            }));
        });

        return group;
    }
}
