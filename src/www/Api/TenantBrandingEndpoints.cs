using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.TenantProfiles;
using Microsoft.AspNetCore.Http;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 租户品牌图片公开资源端点：/branding/logo 与 /branding/favicon，租户路径下由中间件写入租户上下文。
/// </summary>
public static class TenantBrandingEndpoints
{
    /// <summary>注册租户品牌资源端点。</summary>
    public static IEndpointRouteBuilder MapTenantBrandingEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/branding/logo", (HttpContext context, IIdentityDirectory directory, ITenantProfileService profileService, CancellationToken cancellationToken)
            => GetAssetAsync(context, TenantBrandingAssetKind.Logo, directory, profileService, cancellationToken));
        app.MapGet("/branding/favicon", (HttpContext context, IIdentityDirectory directory, ITenantProfileService profileService, CancellationToken cancellationToken)
            => GetAssetAsync(context, TenantBrandingAssetKind.Favicon, directory, profileService, cancellationToken));
        return app;
    }

    /// <summary>读取当前租户（无租户上下文时回退系统租户）的指定品牌图片并返回二进制响应。</summary>
    private static async Task<IResult> GetAssetAsync(
        HttpContext context,
        TenantBrandingAssetKind kind,
        IIdentityDirectory directory,
        ITenantProfileService profileService,
        CancellationToken cancellationToken)
    {
        Guid? tenantId = context.Items.TryGetValue("IdentityTenantId", out var raw) && raw is Guid id ? id : null;
        if (!tenantId.HasValue)
        {
            var systemTenant = await directory.FindTenantByCodeAsync("system", cancellationToken);
            tenantId = systemTenant?.Id;
        }
        if (!tenantId.HasValue)
            return Results.NotFound();

        var asset = await profileService.GetAssetAsync(tenantId.Value, kind, cancellationToken);
        if (asset is null)
            return Results.NotFound();

        context.Response.Headers.CacheControl = "public, max-age=300";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return Results.File(asset.Data, asset.ContentType);
    }
}
