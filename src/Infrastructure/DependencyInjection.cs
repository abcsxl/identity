using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Accounts;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Email;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Keys;
using abcsxl.identity.Application.Auth.Logout;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Auth.Sessions;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Application.Auth.TenantManagement;
using abcsxl.identity.Application.Auth.Users;
using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Accounts;
using abcsxl.identity.Infrastructure.Clients;
using abcsxl.identity.Infrastructure.Email;
using abcsxl.identity.Infrastructure.ExternalAuth;
using abcsxl.identity.Infrastructure.Keys;
using abcsxl.identity.Infrastructure.Logout;
using abcsxl.identity.Infrastructure.Persistence;
using abcsxl.identity.Infrastructure.Providers;
using abcsxl.identity.Infrastructure.Provisioning;
using abcsxl.identity.Infrastructure.Security;
using abcsxl.identity.Infrastructure.Sessions;
using abcsxl.identity.Infrastructure.Sms;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Validation;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace abcsxl.identity.Infrastructure;

/// <summary>
/// Infrastructure 层服务注册扩展。
/// </summary>
public static class DependencyInjection
{
    /// <summary>
    /// 注册数据库、Identity、OpenIddict 服务端/校验组件及认证目录查询实现。
    /// </summary>
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration, bool isDevelopment)
    {
        var provider = configuration["Database:Provider"] ?? "PostgreSql";
        if (!string.Equals(provider, "PostgreSql", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"当前版本仅实现 PostgreSQL 数据库提供程序，Database:Provider={provider} 不受支持。");
        }

        var connectionString = configuration.GetConnectionString("DefaultConnection")
            ?? throw new InvalidOperationException("缺少连接串 ConnectionStrings:DefaultConnection。");

        services.AddDbContext<IdentityDbContext>(options =>
        {
            options.UseNpgsql(connectionString, npgsql => npgsql.MigrationsAssembly(typeof(IdentityDbContext).Assembly.FullName));
        });

        services.AddIdentity<ApplicationUser, ApplicationRole>(options =>
            {
                // 改动说明：密码规则改为租户感知，基础策略只保留最低限制，
                // 实际的最小长度与复杂度由 TenantPasswordValidator 按租户设置校验。
                options.Password.RequiredLength = 6;
                options.Password.RequireDigit = false;
                options.Password.RequireLowercase = false;
                options.Password.RequireUppercase = false;
                options.Password.RequireNonAlphanumeric = false;
                options.User.RequireUniqueEmail = false;
                options.Lockout.AllowedForNewUsers = true;
                options.Lockout.MaxFailedAccessAttempts = 5;
                options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            })
            .AddEntityFrameworkStores<IdentityDbContext>()
            .AddDefaultTokenProviders()
            .AddPasswordValidator<TenantPasswordValidator>();
        // 替换 Identity 默认用户校验器：默认校验器按全局 UserNameIndex 语义查重会拒绝跨租户同名用户，
        // 这里统一改为租户内唯一校验，与 (NormalizedUserName, TenantId) 复合唯一索引保持一致。
        services.Replace(ServiceDescriptor.Scoped<IUserValidator<ApplicationUser>, TenantAwareUserValidator>());
        // 角色校验同样改为租户内唯一，替换默认的全局角色名唯一校验。
        services.Replace(ServiceDescriptor.Scoped<IRoleValidator<ApplicationRole>, TenantAwareRoleValidator>());

        services.ConfigureApplicationCookie(options =>
        {
            options.LoginPath = "/Account/Login";
            options.AccessDeniedPath = "/Account/Denied";
            options.Cookie.Name = IdentityCookieDefaults.ApplicationCookieName;
            // 固定根路径：租户登录页与 OIDC 登出端点可能位于不同路径（/tenants/{code}/...），
            // 不固定路径会导致签出时下发的删除 Cookie 路径与实际写入路径不一致，旧会话清不掉。
            options.Cookie.Path = "/";
            // 管理台会话不宜过长：8 小时滑动过期，闲置自动失效。
            options.ExpireTimeSpan = TimeSpan.FromHours(8);
            options.SlidingExpiration = true;
        });

        services.AddOpenIddict()
            .AddCore(options =>
            {
                options.UseEntityFrameworkCore()
                    .UseDbContext<IdentityDbContext>()
                    .ReplaceDefaultEntities<Guid>();
            })
            .AddServer(options =>
            {
                // 端点使用相对 URI（无前导 /），才能与租户 PathBase=/tenants/{code} 组合成租户级端点地址。
                options.SetTokenEndpointUris("connect/token")
                    .SetAuthorizationEndpointUris("connect/authorize")
                    .SetUserInfoEndpointUris("connect/userinfo")
                    .SetEndSessionEndpointUris("connect/logout")
                    .SetRevocationEndpointUris("connect/revocation");

                options.AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .AllowPasswordFlow()
                    .AllowClientCredentialsFlow()
                    .AllowCustomFlow("sms")
                    .AllowCustomFlow("social");

                options.RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Phone, Scopes.Roles, Scopes.OfflineAccess);

                var useDevelopmentCertificates = isDevelopment || configuration.GetValue<bool>("OpenIddict:UseDevelopmentCertificates");
                if (useDevelopmentCertificates)
                {
                    options.AddDevelopmentEncryptionCertificate()
                        .AddDevelopmentSigningCertificate();
                }
                else
                {
                    var certificatePath = configuration["OpenIddict:SigningCertificatePath"]
                        ?? throw new InvalidOperationException("非开发环境必须配置 OpenIddict:SigningCertificatePath。");
                    var certificatePassword = configuration["OpenIddict:SigningCertificatePassword"]
                        ?? throw new InvalidOperationException("非开发环境必须配置 OpenIddict:SigningCertificatePassword。");
                    var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(certificatePath, certificatePassword);
                    options.AddSigningCertificate(certificate)
                        .AddEncryptionCertificate(certificate);
                }

                options.DisableAccessTokenEncryption();
                options.SetIssuer(configuration["OpenIddict:Issuer"] ?? "http://localhost:7201");
                options.SetAccessTokenLifetime(TimeSpan.FromMinutes(60));
                options.SetRefreshTokenLifetime(TimeSpan.FromDays(30));

                options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough()
                    .EnableStatusCodePagesIntegration()
                    .DisableTransportSecurityRequirement();
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();
            });

        services.AddScoped<IProvisioningService, ProvisioningService>();
        services.AddScoped<IIdentityDirectory, IdentityDirectory>();

        services.AddSingleton<IProviderScenarioRegistry, BuiltInProviderScenarioCatalog>();
        services.AddSingleton<ISecretCipher, AesGcmSecretCipher>();
        services.AddSingleton<ISecretCipher, Sm4GcmSecretCipher>();
        services.AddSingleton<ISecretCipherRegistry, SecretCipherRegistry>();
        services.AddSingleton<ISecretKeyRing, SecretKeyRing>();
        services.AddSingleton<ISecretProtector, KeyRingSecretProtector>();
        services.AddScoped<ISecretMigrationService, SecretMigrationService>();
        services.AddSingleton<ISmsCodeHasher, HmacSmsCodeHasher>();
        services.AddScoped<IProviderConfigService, TenantProviderConfigService>();
        services.AddScoped<ILoginCapabilityService, LoginCapabilityService>();
        services.AddScoped<IExternalAuthService, ExternalAuthService>();
        services.AddScoped<IExternalAuthProvider, WeChatMiniProgramProvider>();
        services.AddScoped<IExternalAuthProvider, DouyinMiniProgramProvider>();
        services.AddScoped<IExternalAuthProvider, AlipayMiniProgramProvider>();
        services.AddHttpClient(WeChatMiniProgramProvider.HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(10);
        });

        services.Configure<SmsOptions>(configuration.GetSection(SmsOptions.SectionName));
        services.AddScoped<ISmsSender, TenantRoutingSmsSender>();
        services.AddHttpClient(TenantRoutingSmsSender.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(10));
        // 邮件通道：配置 Smtp 时真实发送；开发环境或显式 Log 时只写日志；
        // 其余情况用不可用实现，避免生产静默把邮件正文写进日志。
        var emailDelivery = configuration["Email:Delivery"];
        if (string.Equals(emailDelivery, "Smtp", StringComparison.OrdinalIgnoreCase))
            services.AddScoped<IEmailSender, SmtpEmailSender>();
        else if (string.Equals(emailDelivery, "Log", StringComparison.OrdinalIgnoreCase) || isDevelopment)
            services.AddScoped<IEmailSender, LogEmailSender>();
        else
            services.AddScoped<IEmailSender, UnavailableEmailSender>();
        services.AddSingleton<IPhoneNumberNormalizer, PhoneNumberNormalizer>();
        services.AddScoped<ISmsCodeService, SmsCodeService>();
        services.AddScoped<IAccountService, AccountService>();
        services.AddScoped<IClientPolicyService, ClientPolicyService>();
        services.AddScoped<IClientManagementService, ClientManagementService>();
        services.AddScoped<IScopeManagementService, ScopeManagementService>();
        services.AddScoped<IUserManagementService, UserManagementService>();
        services.AddScoped<IAdminAuthorizationService, AdminAuthorizationService>();
        services.AddScoped<IRoleManagementService, RoleManagementService>();
        services.AddScoped<IRolePresetSeeder, RolePresetSeeder>();
        services.AddScoped<IUserSessionService, UserSessionService>();
        services.AddScoped<ILogoutNotificationService, LogoutNotificationService>();
        services.AddHttpClient(LogoutNotificationService.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(5));
        services.AddSingleton<LogoutNotificationQueue>();
        services.AddSingleton<ILogoutNotificationQueue>(sp => sp.GetRequiredService<LogoutNotificationQueue>());
        services.AddScoped<ITenantProfileService, TenantProfileService>();
        services.AddScoped<ITenantSettingsService, TenantSettingsService>();
        services.AddScoped<IAuditLogService, AuditLogService>();
        services.AddScoped<ITenantManagementService, TenantManagementService>();
        services.AddSingleton<ITenantSettingSchemaRegistry, TenantSettingSchemaRegistry>();
        services.AddScoped<IAccountEventPublisher, AccountEventPublisher>();

        services.AddHttpContextAccessor();
        services.AddSingleton<TenantKeyMaterialCache>();
        services.AddScoped<ITenantKeyService, TenantKeyService>();
        services.AddSingleton<IPostConfigureOptions<OpenIddictServerOptions>, TenantOpenIddictServerOptionsPostConfigure>();
        services.AddSingleton<IOptionsMonitor<OpenIddictServerOptions>, TenantOpenIddictServerOptionsMonitor>();
        services.AddSingleton<IPostConfigureOptions<OpenIddictValidationOptions>, TenantOpenIddictValidationOptionsPostConfigure>();
        services.AddSingleton<IOptionsMonitor<OpenIddictValidationOptions>, TenantOpenIddictValidationOptionsMonitor>();

        return services;
    }
}
