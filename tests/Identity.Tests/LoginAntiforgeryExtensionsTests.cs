using System.Security.Claims;
using System.Text;
using abcsxl.identity.www.Services;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Identity.Tests;

/// <summary>
/// 登录表单防伪校验扩展测试，覆盖匿名校验与已登录会话重复提交的兼容逻辑。
/// </summary>
public class LoginAntiforgeryExtensionsTests
{
    private const string CookieName = "test-antiforgery";

    /// <summary>
    /// 构建包含防伪服务和数据保护的服务容器。
    /// </summary>
    private static ServiceProvider BuildServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection();
        services.AddAntiforgery(options => options.Cookie.Name = CookieName);
        return services.BuildServiceProvider();
    }

    /// <summary>
    /// 在匿名上下文中生成防伪令牌，返回 Cookie 与表单令牌。
    /// </summary>
    private static (string CookieHeader, string FormFieldName, string RequestToken) IssueAnonymousTokens(IServiceProvider services)
    {
        var context = new DefaultHttpContext { RequestServices = services };
        context.Request.Scheme = "http";
        context.Request.Host = new HostString("localhost");
        context.Request.Path = "/tenants/demo/Account/Login";
        var antiforgery = services.GetRequiredService<IAntiforgery>();
        var tokens = antiforgery.GetAndStoreTokens(context);
        var setCookie = context.Response.Headers.SetCookie.ToString();
        var cookiePair = setCookie.Split(';')[0];
        return (cookiePair, tokens.FormFieldName ?? "__RequestVerificationToken", tokens.RequestToken ?? string.Empty);
    }

    /// <summary>
    /// 构造携带防伪 Cookie 与表单令牌的 POST 请求上下文。
    /// </summary>
    private static DefaultHttpContext BuildPostContext(
        IServiceProvider services,
        string cookieHeader,
        string formFieldName,
        string requestToken,
        string path,
        ClaimsPrincipal? user)
    {
        var context = new DefaultHttpContext { RequestServices = services };
        context.Request.Method = "POST";
        context.Request.Scheme = "http";
        context.Request.Host = new HostString("localhost");
        context.Request.Path = path;
        context.Request.Headers.Cookie = cookieHeader;
        var body = Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(formFieldName)}={Uri.EscapeDataString(requestToken)}");
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.ContentLength = body.Length;
        context.Request.Body = new MemoryStream(body);
        if (user is not null)
            context.User = user;
        return context;
    }

    /// <summary>
    /// 匿名请求正常校验通过。
    /// </summary>
    [Fact]
    public async Task Anonymous_request_with_valid_token_succeeds()
    {
        using var services = BuildServices();
        var (cookieHeader, fieldName, requestToken) = IssueAnonymousTokens(services);
        var context = BuildPostContext(services, cookieHeader, fieldName, requestToken,
            "/tenants/demo/Account/Login", user: null);
        var antiforgery = services.GetRequiredService<IAntiforgery>();

        var result = await antiforgery.ValidateLoginAntiforgeryAsync(context, NullLogger.Instance);

        Assert.True(result);
    }

    /// <summary>
    /// 已登录请求提交匿名页面令牌时，退回匿名身份复核通过，并恢复原用户主体。
    /// </summary>
    [Fact]
    public async Task Authenticated_request_with_anonymous_token_falls_back_to_anonymous_validation()
    {
        using var services = BuildServices();
        var (cookieHeader, fieldName, requestToken) = IssueAnonymousTokens(services);
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            new[] { new Claim(ClaimTypes.NameIdentifier, "user-1") }, "Identity.Application"));
        var context = BuildPostContext(services, cookieHeader, fieldName, requestToken,
            "/tenants/demo/Account/Login", user);
        var antiforgery = services.GetRequiredService<IAntiforgery>();

        var result = await antiforgery.ValidateLoginAntiforgeryAsync(context, NullLogger.Instance);

        Assert.True(result);
        Assert.Same(user, context.User);
        Assert.True(context.User.Identity?.IsAuthenticated);
    }

    /// <summary>
    /// 已登录请求携带错误令牌时，匿名复核仍失败并返回 false。
    /// </summary>
    [Fact]
    public async Task Authenticated_request_with_invalid_token_returns_false()
    {
        using var services = BuildServices();
        var (cookieHeader, fieldName, _) = IssueAnonymousTokens(services);
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            new[] { new Claim(ClaimTypes.NameIdentifier, "user-1") }, "Identity.Application"));
        var context = BuildPostContext(services, cookieHeader, fieldName, "invalid-token",
            "/tenants/demo/Account/Login", user);
        var antiforgery = services.GetRequiredService<IAntiforgery>();

        var result = await antiforgery.ValidateLoginAntiforgeryAsync(context, NullLogger.Instance);

        Assert.False(result);
        Assert.Same(user, context.User);
    }

    /// <summary>
    /// 匿名请求携带错误令牌返回 false。
    /// </summary>
    [Fact]
    public async Task Anonymous_request_with_invalid_token_returns_false()
    {
        using var services = BuildServices();
        var (cookieHeader, fieldName, _) = IssueAnonymousTokens(services);
        var context = BuildPostContext(services, cookieHeader, fieldName, "invalid-token",
            "/tenants/demo/Account/Login", user: null);
        var antiforgery = services.GetRequiredService<IAntiforgery>();

        var result = await antiforgery.ValidateLoginAntiforgeryAsync(context, NullLogger.Instance);

        Assert.False(result);
    }
}
