using com.abcsxl.identity.Application.Abstractions;
using com.abcsxl.identity.Domain.Entities;
using com.abcsxl.identity.Infrastructure.Persistence;
using com.abcsxl.identity.Infrastructure.Provisioning;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace com.abcsxl.identity.Infrastructure;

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

        services.AddIdentity<ApplicationUser, IdentityRole<Guid>>(options =>
            {
                options.Password.RequiredLength = 8;
                options.Password.RequireDigit = true;
                options.Password.RequireLowercase = true;
                options.Password.RequireUppercase = true;
                options.Password.RequireNonAlphanumeric = true;
                options.User.RequireUniqueEmail = false;
                options.Lockout.AllowedForNewUsers = true;
                options.Lockout.MaxFailedAccessAttempts = 5;
                options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            })
            .AddEntityFrameworkStores<IdentityDbContext>()
            .AddDefaultTokenProviders();

        services.ConfigureApplicationCookie(options =>
        {
            options.LoginPath = "/Account/Login";
            options.AccessDeniedPath = "/Account/Denied";
            options.Cookie.Name = "com.abcsxl.identity.session";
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
                options.SetTokenEndpointUris("/connect/token")
                    .SetAuthorizationEndpointUris("/connect/authorize")
                    .SetUserInfoEndpointUris("/connect/userinfo")
                    .SetEndSessionEndpointUris("/connect/logout")
                    .SetRevocationEndpointUris("/connect/revocation");

                options.AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow();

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

        return services;
    }
}
