using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

// 集成测试共享同一个数据库与开发种子，串行执行避免互相干扰。
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Identity.Tests;

/// <summary>
/// 认证流程集成测试：通过 WebApplicationFactory 启动真实应用，连接 IDENTITY_TEST_DB 指定的 PostgreSQL。
/// 未设置环境变量时直接返回。覆盖授权码、密码/刷新、MFA 拒绝与服务间会话吊销。
/// </summary>
public class AuthFlowIntegrationTests : IDisposable
{
    private static string? ConnectionString => Environment.GetEnvironmentVariable("IDENTITY_TEST_DB");
    private WebApplicationFactory<Program>? _factory;

    private WebApplicationFactory<Program> Factory()
    {
        if (_factory is not null)
            return _factory;
        // Program 在构建阶段就读取连接串，必须通过环境变量进入默认配置源；
        // 仅用 ConfigureAppConfiguration 会晚于 AddInfrastructure 生效。
        Environment.SetEnvironmentVariable("ConnectionStrings__DefaultConnection", ConnectionString);
        Environment.SetEnvironmentVariable("OpenIddict__Issuer", "http://localhost");
        Environment.SetEnvironmentVariable("Sms__DevMode", "true");
        Environment.SetEnvironmentVariable("Sms__DevFixedCode", "123456");
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder => builder.UseEnvironment("Development"));
        return _factory;
    }

    /// <inheritdoc />
    public void Dispose() => _factory?.Dispose();

    private HttpClient CreateClient(bool allowRedirect = true)
        => Factory().CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = allowRedirect });

    private static FormUrlEncodedContent Form(params (string Key, string Value)[] values)
        => new(values.Select(x => new KeyValuePair<string, string>(x.Key, x.Value)));

    private static async Task<JsonDocument> TokenAsync(HttpClient client, params (string Key, string Value)[] values)
    {
        using var response = await client.PostAsync("/tenants/demo/connect/token", Form(values));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    }

    private static async Task<HttpResponseMessage> TokenRawAsync(HttpClient client, params (string Key, string Value)[] values)
        => await client.PostAsync("/tenants/demo/connect/token", Form(values));

    /// <summary>client_credentials 签发访问令牌且没有刷新令牌。</summary>
    [Fact]
    public async Task ClientCredentials_IssuesAccessTokenWithoutRefreshToken()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            return;
        using var client = CreateClient();
        using var token = await TokenAsync(client,
            ("grant_type", "client_credentials"),
            ("client_id", "demo-service"),
            ("client_secret", "demo-service-secret"),
            ("scope", "api:internal"));
        Assert.False(string.IsNullOrWhiteSpace(token.RootElement.GetProperty("access_token").GetString()));
        Assert.False(token.RootElement.TryGetProperty("refresh_token", out _));
    }

    /// <summary>密码登录、刷新令牌、会话列表与全部吊销，吊销后旧刷新令牌失效。</summary>
    [Fact]
    public async Task PasswordGrant_RefreshAndSessionRevocation()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            return;
        using var client = CreateClient();
        using var token = await TokenAsync(client,
            ("grant_type", "password"),
            ("client_id", "demo-mobile"),
            ("username", "+8613700000099"),
            ("password", "Demo@123456"),
            ("scope", "openid profile offline_access"));
        var accessToken = token.RootElement.GetProperty("access_token").GetString();
        var refreshToken = token.RootElement.GetProperty("refresh_token").GetString();
        Assert.False(string.IsNullOrWhiteSpace(accessToken));
        Assert.False(string.IsNullOrWhiteSpace(refreshToken));

        using var refreshed = await TokenAsync(client,
            ("grant_type", "refresh_token"),
            ("client_id", "demo-mobile"),
            ("refresh_token", refreshToken!));
        var refreshedAccess = refreshed.RootElement.GetProperty("access_token").GetString();
        Assert.False(string.IsNullOrWhiteSpace(refreshedAccess));

        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", refreshedAccess);
        using var sessions = JsonDocument.Parse(await client.GetStringAsync("/tenants/demo/api/account/me/sessions"));
        Assert.True(sessions.RootElement.GetProperty("sessions").GetArrayLength() >= 1);

        using var revokeAll = await client.DeleteAsync("/tenants/demo/api/account/me/sessions");
        Assert.Equal(HttpStatusCode.OK, revokeAll.StatusCode);

        using var after = JsonDocument.Parse(await client.GetStringAsync("/tenants/demo/api/account/me/sessions"));
        Assert.Equal(0, after.RootElement.GetProperty("sessions").GetArrayLength());

        // 全部吊销会刷新安全戳，旧刷新令牌必须失效。
        using var rejected = await TokenRawAsync(client,
            ("grant_type", "refresh_token"),
            ("client_id", "demo-mobile"),
            ("refresh_token", refreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
    }

    /// <summary>启用 MFA 的账号不能走直接 grant 绕过第二因素。</summary>
    [Fact]
    public async Task MfaEnabled_RejectsDirectGrant()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            return;
        using var scope = Factory().Services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = await userManager.FindByNameAsync("password-user");
        Assert.NotNull(user);
        user!.TwoFactorEnabled = true;
        await userManager.UpdateAsync(user);
        try
        {
            using var client = CreateClient();
            using var response = await TokenRawAsync(client,
                ("grant_type", "password"),
                ("client_id", "demo-mobile"),
                ("username", "+8613700000099"),
                ("password", "Demo@123456"));
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var body = await response.Content.ReadAsStringAsync();
            Assert.Contains("MFA_REQUIRED", body);
        }
        finally
        {
            user.TwoFactorEnabled = false;
            await userManager.UpdateAsync(user);
        }
    }

    /// <summary>授权码 + PKCE：通过托管登录页登录后换取令牌。</summary>
    [Fact]
    public async Task AuthorizationCodeFlow_WithInteractiveLogin()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            return;
        using var client = CreateClient(allowRedirect: false);
        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var authorize = "/tenants/demo/connect/authorize?response_type=code&client_id=demo-web"
            + "&redirect_uri=" + Uri.EscapeDataString("http://localhost:3000/callback")
            + "&scope=openid%20profile&state=test-state"
            + "&code_challenge=" + challenge + "&code_challenge_method=S256";

        using var first = await client.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var loginLocation = first.Headers.Location!.ToString();
        Assert.Contains("/tenants/demo/Account/Login", loginLocation);

        var loginPage = await client.GetStringAsync(loginLocation);
        var fields = ParseHiddenInputs(loginPage);
        fields["UserName"] = "demo-user";
        fields["Password"] = "Demo@123456";
        using var login = await client.PostAsync("/tenants/demo/Account/Login", new FormUrlEncodedContent(fields));
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);

        var backToAuthorize = login.Headers.Location!.ToString();
        using var authorized = await client.GetAsync(backToAuthorize);
        Assert.Equal(HttpStatusCode.Redirect, authorized.StatusCode);
        var callback = authorized.Headers.Location!.ToString();
        Assert.StartsWith("http://localhost:3000/callback", callback);
        var code = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(callback).Query)["code"].FirstOrDefault();
        Assert.False(string.IsNullOrWhiteSpace(code));

        using var token = await TokenAsync(client,
            ("grant_type", "authorization_code"),
            ("client_id", "demo-web"),
            ("client_secret", "demo-secret"),
            ("redirect_uri", "http://localhost:3000/callback"),
            ("code", code!),
            ("code_verifier", verifier));
        Assert.False(string.IsNullOrWhiteSpace(token.RootElement.GetProperty("access_token").GetString()));
    }

    /// <summary>解析页面表单中的隐藏字段（含防伪令牌）。</summary>
    private static Dictionary<string, string> ParseHiddenInputs(string html)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in Regex.Matches(html, "<input[^>]*>", RegexOptions.IgnoreCase))
        {
            var tag = match.Value;
            var name = Regex.Match(tag, "name=\"([^\"]+)\"").Groups[1].Value;
            var value = Regex.Match(tag, "value=\"([^\"]*)\"").Groups[1].Value;
            if (!string.IsNullOrEmpty(name))
                result[name] = WebUtility.HtmlDecode(value);
        }
        return result;
    }
}
