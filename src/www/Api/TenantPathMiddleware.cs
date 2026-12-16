using abcsxl.identity.Application.Abstractions;
using Microsoft.AspNetCore.Http;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 租户路径解析中间件：将 /realms/{realm}/... 请求转换为 PathBase=/realms/{realm} 与相对 Path，
/// 使 OpenIddict 端点、统一认证 API 都能在租户级路径下复用同一套相对路由。
/// </summary>
public sealed class TenantPathMiddleware
{
    private readonly RequestDelegate _next;

    /// <summary>构造函数。</summary>
    public TenantPathMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    /// <summary>解析租户路径并写入租户上下文。</summary>
    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? string.Empty;
        const string prefix = "/realms/";
        if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            var rest = path[prefix.Length..];
            var slashIndex = rest.IndexOf('/');
            var realm = slashIndex >= 0 ? rest[..slashIndex] : rest;
            if (!string.IsNullOrWhiteSpace(realm))
            {
                var directory = context.RequestServices.GetRequiredService<IIdentityDirectory>();
                var tenant = await directory.FindTenantByRealmAsync(realm, context.RequestAborted);
                if (tenant is null)
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    context.Response.ContentType = "application/json; charset=utf-8";
                    await context.Response.WriteAsync("{\"code\":\"TENANT_NOT_FOUND\",\"message\":\"租户不存在。\"}");
                    return;
                }

                context.Items["IdentityTenantId"] = tenant.Id;
                context.Items["IdentityTenantRealm"] = tenant.Realm;
                context.Request.PathBase = context.Request.PathBase.Add("/realms/" + tenant.Realm);
                context.Request.Path = slashIndex >= 0 ? rest[slashIndex..] : "/";
            }
        }

        await _next(context);
    }
}
