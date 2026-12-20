namespace abcsxl.identity.www.Middleware;

/// <summary>
/// 基础安全响应头：防点击劫持、MIME 嗅探与来源滥用，并给出可用的 CSP 基线。
/// 页面含内联脚本与样式，故 CSP 暂允许 unsafe-inline；后续可改为 nonce。
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    /// <summary>构造函数。</summary>
    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    /// <summary>写入安全响应头后继续请求管线。</summary>
    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        // frame-src 放开 http/https：front-channel 登出页需要内嵌各客户端地址。
        headers["Content-Security-Policy"] =
            "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; " +
            "img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
            "frame-src http: https:; connect-src 'self'";
        return _next(context);
    }
}
