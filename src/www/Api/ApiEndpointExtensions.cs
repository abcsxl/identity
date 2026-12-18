using abcsxl.identity.www.Api;

namespace abcsxl.identity.www.Api;

/// <summary>
/// Api 文件夹内所有 Minimal API 端点的统一注册入口。
/// </summary>
public static class ApiEndpointExtensions
{
    /// <summary>映射 OIDC 端点、管理 API 与健康检查。</summary>
    public static WebApplication MapApiEndpoints(this WebApplication app)
    {
        app.MapGet("/", () => Results.Redirect("/Admin"));

        var group = app.MapGroup(string.Empty);
        group.MapOidcEndpoints();
        group.MapAdminApiEndpoints();
        group.MapAdminProviderEndpoints();
        group.MapAdminTenantEndpoints();
        group.MapAdminKeyEndpoints();
        group.MapAdminResourceEndpoints();
        group.MapServiceUserEndpoints();
        group.MapAuthEndpoints();
        app.MapTenantBrandingEndpoints();
        return app;
    }
}
