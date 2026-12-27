namespace abcsxl.identity.www.Middleware;

/// <summary>
/// 基础安全响应头：防点击劫持、MIME 嗅探与来源滥用，并给出可用的 CSP 基线。
/// 页面含内联脚本与样式，故 CSP 暂允许 unsafe-inline；后续可改为 nonce。
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IWebHostEnvironment _environment;

    /// <summary>构造函数。</summary>
    public SecurityHeadersMiddleware(RequestDelegate next, IWebHostEnvironment environment)
    {
        _next = next;
        _environment = environment;
    }

    /// <summary>写入安全响应头后继续请求管线。</summary>
    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        // 登录、二次验证、改密等账号页的表单提交成功后，会经同源 authorize 再重定向到接入方回调地址；
        // 浏览器对 form-action 的约束会覆盖整条表单重定向链，因此账号页不能只允许 'self'，
        // 否则 302 到外部 admin 回调被浏览器拦截，表现为点击登录后页面长时间不跳转。
        // 仅对账号页放开外部回调来源（生产 https，开发额外允许本机 http 回调），其他管理页面保持 'self'。
        var path = context.Request.Path.Value ?? string.Empty;
        var isAccountPage = path.StartsWith("/Account/", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("/Account/", StringComparison.OrdinalIgnoreCase);
        var formAction = isAccountPage
            ? (_environment.IsDevelopment()
                ? "'self' https: http://localhost:* http://127.0.0.1:*"
                : "'self' https:")
            : "'self'";
        // frame-src 放开 http/https：front-channel 登出页需要内嵌各客户端地址。
        headers["Content-Security-Policy"] =
            $"default-src 'self'; base-uri 'self'; form-action {formAction}; frame-ancestors 'none'; " +
            "img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
            "frame-src http: https:; connect-src 'self'";
        return _next(context);
    }
}
