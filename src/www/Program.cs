using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Provisioning;
using abcsxl.identity.Infrastructure;
using abcsxl.identity.Infrastructure.Persistence;
using abcsxl.identity.www.Api;
using abcsxl.identity.www.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Localization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;

var builder = WebApplication.CreateBuilder(args);

// DataProtection：密钥持久化后，Pod 重启不会让管理台会话 Cookie 全部失效。
// 生产部署必须把 KeysPath 指到持久卷；CertificatePath 可选，用于加密静态密钥文件。
var dataProtection = builder.Services.AddDataProtection().SetApplicationName("abcsxl.identity");
var dataProtectionKeysPath = builder.Configuration["DataProtection:KeysPath"];
if (!string.IsNullOrWhiteSpace(dataProtectionKeysPath))
{
    var keysDirectory = new DirectoryInfo(dataProtectionKeysPath);
    if (!keysDirectory.Exists)
        keysDirectory.Create();
    dataProtection.PersistKeysToFileSystem(keysDirectory);
}
var dataProtectionCertificatePath = builder.Configuration["DataProtection:CertificatePath"];
if (!string.IsNullOrWhiteSpace(dataProtectionCertificatePath) && File.Exists(dataProtectionCertificatePath))
{
    dataProtection.ProtectKeysWithCertificate(X509CertificateLoader.LoadPkcs12FromFile(
        dataProtectionCertificatePath, builder.Configuration["DataProtection:CertificatePassword"]));
}
// 生产必须持久化密钥，否则每次重启都会让管理台会话失效且没有提示。
if (!builder.Environment.IsDevelopment()
    && string.IsNullOrWhiteSpace(dataProtectionKeysPath)
    && string.IsNullOrWhiteSpace(dataProtectionCertificatePath))
{
    throw new InvalidOperationException("生产环境必须配置 DataProtection:KeysPath（或 CertificatePath），否则重启后管理台会话全部失效。");
}

// 界面文案本地化：英文为默认语言，简体中文按浏览器或用户切换生效。
builder.Services.AddLocalization(options => options.ResourcesPath = "Resources");
builder.Services.Configure<RequestLocalizationOptions>(options =>
{
    var supported = new[] { new CultureInfo("en"), new CultureInfo("zh-Hans") };
    options.DefaultRequestCulture = new RequestCulture("en");
    options.SupportedCultures = supported;
    options.SupportedUICultures = supported;
    options.RequestCultureProviders = new List<IRequestCultureProvider>
    {
        new QueryStringRequestCultureProvider(),
        new CookieRequestCultureProvider(),
        new AcceptLanguageHeaderRequestCultureProvider()
    };
});

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    // 改动说明：服务部署在 nginx Ingress 后面，必须消费 X-Forwarded-Proto/Host/For，
    // 否则 discovery/JWKS/授权/令牌端点会按内部 HTTP 生成 http:// 地址，导致下游 API 校验令牌失败。
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor
        | ForwardedHeaders.XForwardedProto
        | ForwardedHeaders.XForwardedHost;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

builder.Services.AddControllersWithViews(options => options.Filters.Add(new TenantBrandingFilter()));
builder.Services.AddScoped<ITenantBrandingResolver, TenantBrandingResolver>();
// 跨域：默认不开放；浏览器 SPA 直连时在 Cors:AllowedOrigins 配置白名单。
var corsOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? Array.Empty<string>();
if (corsOrigins.Length > 0)
{
    builder.Services.AddCors(options =>
        options.AddDefaultPolicy(policy => policy.WithOrigins(corsOrigins).AllowAnyHeader().AllowAnyMethod()));
}
// 覆盖 Identity 默认错误描述，让中文界面不再出现框架英文提示。
builder.Services.AddScoped<Microsoft.AspNetCore.Identity.IdentityErrorDescriber, LocalizedIdentityErrorDescriber>();
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    // 显式命名 Cookie，避免与其他接入方/旧版本的默认 Cookie 同名互相覆盖。
    options.Cookie.Name = "identity.antiforgery";
    // 固定到根路径，避免根路径平台登录与 /tenants/{code} 租户登录写入同名不同 Path 的防伪 Cookie，
    // 浏览器同时发送时 ASP.NET Core 会取最后一条陈旧 Cookie 导致防伪校验失败返回 400。
    options.Cookie.Path = "/";
});
builder.Services.AddInfrastructure(builder.Configuration, builder.Environment.IsDevelopment());
// 登出通知后台投递（队列在 Infrastructure 注册，托管服务由宿主注册）。
builder.Services.AddHostedService<abcsxl.identity.Infrastructure.Logout.LogoutNotificationWorker>();
builder.Services.Configure<BootstrapOptions>(builder.Configuration.GetSection(BootstrapOptions.SectionName));

var app = builder.Build();

// 改动说明：必须放在最前面，先按反向代理头还原外部 scheme/host，后续中间件才能生成 https 外部地址。
app.UseForwardedHeaders();
// 语言解析在路由之前，登录页与管理页共用同一套文化设置。
app.UseRequestLocalization();
app.UseMiddleware<abcsxl.identity.www.Middleware.SecurityHeadersMiddleware>();

using (var scope = app.Services.CreateScope())
{
    var dbContext = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
    // 当前只实现 PostgreSQL：先在共享 db_identity 库中创建独立 schema，再执行迁移，避免与旧服务表冲突。
    await dbContext.Database.ExecuteSqlRawAsync("CREATE SCHEMA IF NOT EXISTS \"identity\";");
    await dbContext.Database.MigrateAsync();

    var bootstrap = scope.ServiceProvider.GetRequiredService<IOptions<BootstrapOptions>>().Value;
    await scope.ServiceProvider.GetRequiredService<IProvisioningService>().ProvisionAsync(bootstrap);
    // 为库内所有存量租户补齐预置角色与权限（幂等），覆盖引导配置之外通过管理台创建的租户。
    await scope.ServiceProvider.GetRequiredService<abcsxl.identity.Application.Auth.Roles.IRolePresetSeeder>().SeedAllAsync();
}

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

// 租户路径解析必须先于路由与所有 API 适配，保证 /tenants/{code}/... 正确映射到相对路径。
app.UseMiddleware<TenantPathMiddleware>();
app.UseStaticFiles();
// 统一认证 JSON 登录接口在路由前改写为 OpenIddict 令牌端点自定义 grant 表单请求。
app.UseMiddleware<AuthApiAdapterMiddleware>();
app.UseRouting();
if (corsOrigins.Length > 0)
    app.UseCors();
app.UseAuthentication();
app.UseMiddleware<PasswordChangeGuardMiddleware>();
app.UseAuthorization();

app.MapControllers();
app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Admin}/{action=Index}/{id?}");
app.MapApiEndpoints();

app.Run();

/// <summary>供集成测试 WebApplicationFactory 引用的程序入口标记。</summary>
public partial class Program
{
}
