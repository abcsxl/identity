using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 登录类表单的防伪校验扩展。
/// </summary>
public static class LoginAntiforgeryExtensions
{
    /// <summary>
    /// 校验登录表单防伪令牌，兼容「匿名页面在已登录会话下被重复提交」的场景。
    /// </summary>
    /// <remarks>
    /// 登录页、二次验证页的防伪令牌是在匿名身份下签发的；如果浏览器在首次登录成功下发会话 Cookie 后，
    /// 又提交了仍停留在旧页面上的同一表单（旧标签页、后退页或首次跳转较慢时再次点击），
    /// 当前请求身份已变为已登录用户，直接校验会因身份不匹配返回 400。
    /// 此处先按当前身份校验；仅当当前请求已认证且首次校验失败时，临时切回匿名身份复核一次，结束后恢复原身份。
    /// </remarks>
    public static async Task<bool> ValidateLoginAntiforgeryAsync(
        this IAntiforgery antiforgery,
        HttpContext httpContext,
        ILogger logger)
    {
        try
        {
            await antiforgery.ValidateRequestAsync(httpContext);
            return true;
        }
        catch (AntiforgeryValidationException)
        {
            if (httpContext.User.Identity?.IsAuthenticated != true)
                return false;

            var originalUser = httpContext.User;
            httpContext.User = new ClaimsPrincipal(new ClaimsIdentity());
            try
            {
                await antiforgery.ValidateRequestAsync(httpContext);
                logger.LogInformation("登录表单防伪令牌按匿名身份复核通过，当前请求已持有登录会话，按重复提交兼容处理");
                return true;
            }
            catch (AntiforgeryValidationException)
            {
                return false;
            }
            finally
            {
                httpContext.User = originalUser;
            }
        }
    }
}
