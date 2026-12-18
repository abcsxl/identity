using System.Security.Claims;
using System.Text.Json;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 首次登录强制改密守卫中间件：对已登录 Cookie 用户访问管理页面/管理 API 时检查 MustChangePassword，
/// 未完成改密则跳转到改密页或返回 403 PASSWORD_CHANGE_REQUIRED。
/// </summary>
public sealed class PasswordChangeGuardMiddleware
{
    private readonly RequestDelegate _next;

    /// <summary>构造函数。</summary>
    public PasswordChangeGuardMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    /// <summary>中间件入口。</summary>
    public async Task InvokeAsync(HttpContext context, UserManager<ApplicationUser> userManager, ITenantSettingsService settingsService)
    {
        var path = context.Request.Path.Value ?? string.Empty;
        var isAdminPage = path.StartsWith("/Admin", StringComparison.OrdinalIgnoreCase);
        var isAdminApi = path.StartsWith("/api/admin", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/api/tenant", StringComparison.OrdinalIgnoreCase);
        if (!isAdminPage && !isAdminApi)
        {
            await _next(context);
            return;
        }

        if (context.User.Identity?.IsAuthenticated == true)
        {
            var userIdText = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (Guid.TryParse(userIdText, out var userId))
            {
                var user = await userManager.FindByIdAsync(userId.ToString());
                if (user is not null && user.MustChangePassword)
                {
                    var settings = await settingsService.GetNamespaceAsync(user.TenantId, "password", context.RequestAborted);
                    var force = !settings.TryGetValue("forceChangeOnFirstLogin", out var raw)
                        || !bool.TryParse(raw, out var value)
                        || value;
                    if (force)
                    {
                        if (isAdminApi)
                        {
                            context.Response.StatusCode = StatusCodes.Status403Forbidden;
                            context.Response.ContentType = "application/json; charset=utf-8";
                            await context.Response.WriteAsync(JsonSerializer.Serialize(new { code = "PASSWORD_CHANGE_REQUIRED", message = "首次登录需先修改初始密码。" }));
                            return;
                        }

                        var returnUrl = path + context.Request.QueryString;
                        // 改动说明：租户级路径下必须保留 PathBase，否则强制改密会跳到系统租户入口丢失租户上下文。
                        context.Response.Redirect(context.Request.PathBase + "/Account/ChangePassword?returnUrl=" + Uri.EscapeDataString(returnUrl));
                        return;
                    }
                }
            }
        }

        await _next(context);
    }
}
