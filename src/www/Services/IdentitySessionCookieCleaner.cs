using abcsxl.identity.Application.Auth;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 认证服务会话 Cookie 清理辅助：兼容清理旧版本写入租户路径下的会话 Cookie。
/// </summary>
public static class IdentitySessionCookieCleaner
{
    /// <summary>
    /// 当请求带租户 PathBase 时，额外清理旧版本可能写入该租户路径下的应用 Cookie；
    /// 新版本统一使用根路径 Cookie，签出时由 Cookie 认证处理器清理根路径。
    /// </summary>
    public static void DeleteLegacyPathBaseCookie(HttpContext httpContext)
    {
        if (!httpContext.Request.PathBase.HasValue)
            return;

        httpContext.Response.Cookies.Delete(IdentityCookieDefaults.ApplicationCookieName, new CookieOptions
        {
            Path = httpContext.Request.PathBase.Value,
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = httpContext.Request.IsHttps
        });
    }
}
