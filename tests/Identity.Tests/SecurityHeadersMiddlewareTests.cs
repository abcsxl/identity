using abcsxl.identity.www.Middleware;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.FileProviders;
using Xunit;

namespace Identity.Tests;

/// <summary>
/// 安全响应头中间件测试，锁定账号页与普通页面的 CSP form-action 边界。
/// </summary>
public class SecurityHeadersMiddlewareTests
{
    /// <summary>
    /// 测试用宿主环境描述。
    /// </summary>
    private sealed class TestEnvironment : IWebHostEnvironment
    {
        /// <summary>应用名称。</summary>
        public string ApplicationName { get; set; } = "Identity.Tests";
        /// <summary>静态文件根目录。</summary>
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
        /// <summary>静态文件根路径。</summary>
        public string WebRootPath { get; set; } = string.Empty;
        /// <summary>内容根目录。</summary>
        public string ContentRootPath { get; set; } = string.Empty;
        /// <summary>内容根文件提供器。</summary>
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
        /// <summary>运行环境名称。</summary>
        public string EnvironmentName { get; set; } = "Production";
    }

    /// <summary>
    /// 执行中间件并返回响应头中的 CSP 字符串。
    /// </summary>
    private static async Task<string> GetCspAsync(string path, string environmentName)
    {
        var middleware = new SecurityHeadersMiddleware(
            _ => Task.CompletedTask,
            new TestEnvironment { EnvironmentName = environmentName });
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        await middleware.InvokeAsync(context);
        return context.Response.Headers.ContentSecurityPolicy.ToString();
    }

    /// <summary>
    /// 开发环境账号页放开本机 http 回调来源，避免表单登录重定向到 Admin 回调被浏览器拦截。
    /// </summary>
    [Fact]
    public async Task Account_page_in_development_allows_local_and_https_callback_origins()
    {
        var csp = await GetCspAsync("/tenants/bearingbang/Account/Login", "Development");

        Assert.Contains("form-action 'self' https: http://localhost:* http://127.0.0.1:*;", csp);
    }

    /// <summary>
    /// 生产环境账号页只放行 https 回调来源。
    /// </summary>
    [Fact]
    public async Task Account_page_in_production_only_allows_https_callback_origins()
    {
        var csp = await GetCspAsync("/tenants/bearingbang/Account/Login", "Production");

        Assert.Contains("form-action 'self' https:;", csp);
        Assert.DoesNotContain("http://localhost", csp);
    }

    /// <summary>
    /// 非账号页仍保持表单只提交到同源。
    /// </summary>
    [Fact]
    public async Task Admin_page_keeps_strict_self_form_action()
    {
        var csp = await GetCspAsync("/tenants/bearingbang/Admin/Users", "Development");

        Assert.Contains("form-action 'self';", csp);
        Assert.DoesNotContain("form-action 'self' https:", csp);
    }
}
