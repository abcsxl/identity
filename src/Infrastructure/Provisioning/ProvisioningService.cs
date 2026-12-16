using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Provisioning;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace abcsxl.identity.Infrastructure.Provisioning;

/// <summary>
/// 引导配置执行服务实现：幂等创建租户、用户和 OpenIddict 客户端，不覆盖已有数据。
/// </summary>
public class ProvisioningService : IProvisioningService
{
    private readonly IdentityDbContext _dbContext;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly RoleManager<IdentityRole<Guid>> _roleManager;
    private readonly IOpenIddictApplicationManager _applicationManager;
    private readonly ILogger<ProvisioningService> _logger;

    /// <summary>构造函数。</summary>
    public ProvisioningService(
        IdentityDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        RoleManager<IdentityRole<Guid>> roleManager,
        IOpenIddictApplicationManager applicationManager,
        ILogger<ProvisioningService> logger)
    {
        _dbContext = dbContext;
        _userManager = userManager;
        _roleManager = roleManager;
        _applicationManager = applicationManager;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task ProvisionAsync(BootstrapOptions options, CancellationToken cancellationToken = default)
    {
        var systemAdmin = options.SystemAdmin ?? new BootstrapSystemAdminOptions();
        var systemRealm = string.IsNullOrWhiteSpace(systemAdmin.Realm) ? "system" : systemAdmin.Realm.Trim();
        var systemTenant = await EnsureTenantAsync(systemRealm, string.IsNullOrWhiteSpace(systemAdmin.DisplayName) ? "Identity" : systemAdmin.DisplayName, null, cancellationToken);

        if (!string.IsNullOrWhiteSpace(systemAdmin.UserName) && !string.IsNullOrWhiteSpace(systemAdmin.Password))
        {
            await EnsureUserAsync(systemTenant, systemAdmin.UserName, systemAdmin.Password, "平台管理员", systemAdmin.Email, null, "platform_admin", cancellationToken);
        }

        foreach (var tenantOption in options.Tenants ?? new List<BootstrapTenantOptions>())
        {
            if (string.IsNullOrWhiteSpace(tenantOption.Realm))
                continue;

            var tenant = await EnsureTenantAsync(tenantOption.Realm, tenantOption.DisplayName, tenantOption.Description, cancellationToken);

            foreach (var userOption in tenantOption.Users ?? new List<BootstrapUserOptions>())
            {
                if (string.IsNullOrWhiteSpace(userOption.UserName) || string.IsNullOrWhiteSpace(userOption.Password))
                    continue;
                await EnsureUserAsync(tenant, userOption.UserName, userOption.Password, userOption.DisplayName, userOption.Email, userOption.PhoneNumber, userOption.Role, cancellationToken);
            }

            foreach (var clientOption in tenantOption.Clients ?? new List<BootstrapClientOptions>())
            {
                if (string.IsNullOrWhiteSpace(clientOption.ClientId))
                    continue;
                await EnsureClientAsync(tenant, clientOption, cancellationToken);
            }
        }
    }

    /// <summary>确保租户存在，不存在则创建。</summary>
    private async Task<Tenant> EnsureTenantAsync(string realm, string displayName, string? description, CancellationToken cancellationToken)
    {
        var normalizedRealm = realm.Trim();
        var existing = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Realm == normalizedRealm, cancellationToken);
        if (existing is not null)
            return existing;

        var tenant = Tenant.Create(normalizedRealm, string.IsNullOrWhiteSpace(displayName) ? normalizedRealm : displayName, description);
        _dbContext.Tenants.Add(tenant);
        await _dbContext.SaveChangesAsync(cancellationToken);
        _logger.LogInformation("引导创建租户: Realm={Realm}", tenant.Realm);
        return tenant;
    }

    /// <summary>确保租户内用户存在，不存在则创建并设置密码。</summary>
    private async Task EnsureUserAsync(Tenant tenant, string userName, string password, string? displayName, string? email, string? phoneNumber, string? role, CancellationToken cancellationToken)
    {
        var normalizedName = _userManager.NormalizeName(userName);
        var existing = await _dbContext.Users.FirstOrDefaultAsync(
            x => x.TenantId == tenant.Id && x.NormalizedUserName == normalizedName,
            cancellationToken);
        if (existing is not null)
        {
            if (!string.IsNullOrWhiteSpace(role))
                await EnsureUserRoleAsync(existing, role, cancellationToken);
            return;
        }

        var user = ApplicationUser.Create(tenant.Id, userName, displayName, email, phoneNumber);
        var result = await _userManager.CreateAsync(user, password);
        if (!result.Succeeded)
        {
            var errors = string.Join("; ", result.Errors.Select(x => x.Description));
            throw new InvalidOperationException($"引导创建用户 {userName} 失败: {errors}");
        }
        if (!string.IsNullOrWhiteSpace(role))
            await EnsureUserRoleAsync(user, role, cancellationToken);
        _logger.LogInformation("引导创建用户: Realm={Realm}, UserName={UserName}", tenant.Realm, userName);
    }

    /// <summary>确保角色存在并将用户加入该角色（幂等）。</summary>
    private async Task EnsureUserRoleAsync(ApplicationUser user, string role, CancellationToken cancellationToken)
    {
        var roleName = role.Trim().ToLowerInvariant();
        if (!await _roleManager.RoleExistsAsync(roleName))
        {
            var roleResult = await _roleManager.CreateAsync(new IdentityRole<Guid>(roleName));
            if (!roleResult.Succeeded)
            {
                var errors = string.Join("; ", roleResult.Errors.Select(x => x.Description));
                throw new InvalidOperationException($"引导创建角色 {roleName} 失败: {errors}");
            }
        }
        if (!await _userManager.IsInRoleAsync(user, roleName))
        {
            var addRoleResult = await _userManager.AddToRoleAsync(user, roleName);
            if (!addRoleResult.Succeeded)
            {
                var errors = string.Join("; ", addRoleResult.Errors.Select(x => x.Description));
                throw new InvalidOperationException($"引导为用户 {user.UserName} 分配角色 {roleName} 失败: {errors}");
            }
        }
    }

    /// <summary>确保 OpenIddict 客户端存在，不存在则按配置注册并写入租户归属。</summary>
    private async Task EnsureClientAsync(Tenant tenant, BootstrapClientOptions option, CancellationToken cancellationToken)
    {
        if (await _applicationManager.FindByClientIdAsync(option.ClientId, cancellationToken) is not null)
            return;

        var isPublic = string.IsNullOrWhiteSpace(option.ClientSecret);
        var grantTypes = option.AllowedGrantTypes is { Count: > 0 }
            ? option.AllowedGrantTypes
            : new List<string> { "authorization_code", "refresh_token" };
        var permissions = new HashSet<string>
        {
            Permissions.Endpoints.Token,
            Permissions.Endpoints.Revocation
        };

        foreach (var grantType in grantTypes)
        {
            var normalizedGrant = grantType.Trim().ToLowerInvariant();
            switch (normalizedGrant)
            {
                case "authorization_code":
                    permissions.Add(Permissions.Endpoints.Authorization);
                    permissions.Add(Permissions.Endpoints.EndSession);
                    permissions.Add(Permissions.GrantTypes.AuthorizationCode);
                    permissions.Add(Permissions.ResponseTypes.Code);
                    break;
                case "refresh_token":
                    permissions.Add(Permissions.GrantTypes.RefreshToken);
                    break;
                case "password":
                    permissions.Add(Permissions.GrantTypes.Password);
                    break;
                case "client_credentials":
                    permissions.Add(Permissions.GrantTypes.ClientCredentials);
                    break;
                default:
                    permissions.Add(Permissions.Prefixes.GrantType + normalizedGrant);
                    break;
            }
        }

        foreach (var scope in option.Scopes ?? new List<string>())
        {
            if (!string.IsNullOrWhiteSpace(scope))
                permissions.Add(Permissions.Prefixes.Scope + scope.Trim());
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = option.ClientId.Trim(),
            DisplayName = string.IsNullOrWhiteSpace(option.DisplayName) ? option.ClientId.Trim() : option.DisplayName.Trim(),
            ClientType = isPublic ? ClientTypes.Public : ClientTypes.Confidential,
            ClientSecret = isPublic ? null : option.ClientSecret,
            ConsentType = ConsentTypes.Implicit,
            Requirements = { Requirements.Features.ProofKeyForCodeExchange }
        };

        foreach (var permission in permissions)
            descriptor.Permissions.Add(permission);

        foreach (var redirectUri in option.RedirectUris ?? new List<string>())
        {
            if (!string.IsNullOrWhiteSpace(redirectUri))
                descriptor.RedirectUris.Add(new Uri(redirectUri.Trim()));
        }

        foreach (var logoutUri in option.PostLogoutRedirectUris ?? new List<string>())
        {
            if (!string.IsNullOrWhiteSpace(logoutUri))
                descriptor.PostLogoutRedirectUris.Add(new Uri(logoutUri.Trim()));
        }

        await _applicationManager.CreateAsync(descriptor, cancellationToken);

        var application = await _dbContext.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>()
            .FirstOrDefaultAsync(x => x.ClientId == descriptor.ClientId, cancellationToken);
        if (application is not null)
        {
            _dbContext.Entry(application).Property("TenantId").CurrentValue = tenant.Id;
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        _logger.LogInformation("引导创建客户端: Realm={Realm}, ClientId={ClientId}", tenant.Realm, descriptor.ClientId);
    }
}
