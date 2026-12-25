using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Application.Provisioning;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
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
    private readonly IRolePresetSeeder _rolePresetSeeder;
    private readonly IOpenIddictApplicationManager _applicationManager;
    private readonly IOpenIddictScopeManager _scopeManager;
    private readonly ITenantProfileService _tenantProfileService;
    private readonly ILogger<ProvisioningService> _logger;

    /// <summary>构造函数。</summary>
    public ProvisioningService(
        IdentityDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        IRolePresetSeeder rolePresetSeeder,
        IOpenIddictApplicationManager applicationManager,
        IOpenIddictScopeManager scopeManager,
        ITenantProfileService tenantProfileService,
        ILogger<ProvisioningService> logger)
    {
        _dbContext = dbContext;
        _userManager = userManager;
        _rolePresetSeeder = rolePresetSeeder;
        _applicationManager = applicationManager;
        _scopeManager = scopeManager;
        _tenantProfileService = tenantProfileService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task ProvisionAsync(BootstrapOptions options, CancellationToken cancellationToken = default)
    {
        var systemAdmin = options.SystemAdmin ?? new BootstrapSystemAdminOptions();
        var systemCode = string.IsNullOrWhiteSpace(systemAdmin.Code) ? "system" : systemAdmin.Code.Trim();
        var systemTenant = await EnsureTenantAsync(systemCode, string.IsNullOrWhiteSpace(systemAdmin.DisplayName) ? "Identity" : systemAdmin.DisplayName, null, systemAdmin.Profile, isMaster: true, cancellationToken);

        if (!string.IsNullOrWhiteSpace(systemAdmin.UserName) && !string.IsNullOrWhiteSpace(systemAdmin.Password))
        {
            await EnsureUserAsync(systemTenant, systemAdmin.UserName, systemAdmin.Password, "平台管理员", systemAdmin.Email, null, "platform_admin", true, false, cancellationToken);
        }

        foreach (var tenantOption in options.Tenants ?? new List<BootstrapTenantOptions>())
        {
            if (string.IsNullOrWhiteSpace(tenantOption.Code))
                continue;

            var tenant = await EnsureTenantAsync(tenantOption.Code, tenantOption.DisplayName, tenantOption.Description, tenantOption.Profile, isMaster: false, cancellationToken);

            foreach (var userOption in tenantOption.Users ?? new List<BootstrapUserOptions>())
            {
                if (string.IsNullOrWhiteSpace(userOption.UserName) || string.IsNullOrWhiteSpace(userOption.Password))
                    continue;
                await EnsureUserAsync(tenant, userOption.UserName, userOption.Password, userOption.DisplayName, userOption.Email, userOption.PhoneNumber, userOption.Role, userOption.IsBackendAccount, userOption.MustChangePassword, cancellationToken);
            }

            foreach (var scopeOption in tenantOption.Scopes ?? new List<BootstrapScopeOptions>())
            {
                if (string.IsNullOrWhiteSpace(scopeOption.Name))
                    continue;
                await EnsureScopeAsync(tenant, scopeOption, cancellationToken);
            }

            foreach (var clientOption in tenantOption.Clients ?? new List<BootstrapClientOptions>())
            {
                if (string.IsNullOrWhiteSpace(clientOption.ClientId))
                    continue;
                await EnsureClientAsync(tenant, clientOption, cancellationToken);
            }
        }
    }

    /// <summary>确保租户 Scope 存在并同步受众与启用状态。</summary>
    private async Task EnsureScopeAsync(Tenant tenant, BootstrapScopeOptions option, CancellationToken cancellationToken)
    {
        var name = option.Name.Trim().ToLowerInvariant();
        var existing = await _dbContext.TenantScopes.FirstOrDefaultAsync(x => x.TenantId == tenant.Id && x.Name == name, cancellationToken);
        if (existing is null)
        {
            var created = TenantScope.Create(tenant.Id, name, option.DisplayName ?? name, option.Description, option.Audiences);
            created.Update(option.DisplayName ?? name, option.Description, option.Audiences, option.IsEnabled);
            _dbContext.TenantScopes.Add(created);
        }
        else
        {
            existing.Update(option.DisplayName ?? existing.DisplayName, option.Description, option.Audiences, option.IsEnabled);
        }
        await _dbContext.SaveChangesAsync(cancellationToken);
        if (await _scopeManager.FindByNameAsync(name, cancellationToken) is null)
        {
            await _scopeManager.CreateAsync(new OpenIddictScopeDescriptor
            {
                Name = name,
                DisplayName = option.DisplayName ?? name
            }, cancellationToken);
        }
    }

    /// <summary>
    /// 确保租户及默认资料存在；新建租户时按引导配置初始化品牌资料，已存在租户不覆盖已有品牌修改。
    /// isMaster 为 true 时标记主租户（系统租户），并确保预置控制台角色与权限已就绪。
    /// </summary>
    private async Task<Tenant> EnsureTenantAsync(string code, string displayName, string? description, BootstrapTenantProfileOptions? profileOption, bool isMaster, CancellationToken cancellationToken)
    {
        var normalizedCode = code.Trim();
        var existing = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Code == normalizedCode, cancellationToken);
        if (existing is not null)
        {
            if (isMaster && !existing.IsMaster)
            {
                existing.MarkAsMaster();
                await _dbContext.SaveChangesAsync(cancellationToken);
            }
            await _tenantProfileService.EnsureExistsAsync(existing.Id, cancellationToken);
            await _rolePresetSeeder.SeedAsync(existing, cancellationToken);
            return existing;
        }

        var tenant = Tenant.Create(normalizedCode, string.IsNullOrWhiteSpace(displayName) ? normalizedCode : displayName, description);
        if (isMaster)
            tenant.MarkAsMaster();
        _dbContext.Tenants.Add(tenant);
        _dbContext.TenantProfiles.Add(TenantProfile.CreateDefault(tenant.Id));
        await _dbContext.SaveChangesAsync(cancellationToken);
        await _rolePresetSeeder.SeedAsync(tenant, cancellationToken);
        if (profileOption is not null)
            await _tenantProfileService.UpdateAsync(tenant.Id, MapProfileOption(profileOption), cancellationToken);
        _logger.LogInformation("引导创建租户: Code={Code}", tenant.Code);
        return tenant;
    }

    /// <summary>将引导品牌配置映射为租户资料更新请求，并解码 Base64 图片。</summary>
    private static TenantProfileUpdateRequest MapProfileOption(BootstrapTenantProfileOptions option)
    {
        return new TenantProfileUpdateRequest
        {
            BrandName = option.BrandName,
            PrimaryColor = string.IsNullOrWhiteSpace(option.PrimaryColor) ? TenantProfileDefaults.PrimaryColor : option.PrimaryColor,
            BackgroundColor = string.IsNullOrWhiteSpace(option.BackgroundColor) ? TenantProfileDefaults.BackgroundColor : option.BackgroundColor,
            LoginTitle = option.LoginTitle,
            LoginSubtitle = option.LoginSubtitle,
            FooterText = option.FooterText,
            SupportEmail = option.SupportEmail,
            SupportPhone = option.SupportPhone,
            WebsiteUrl = option.WebsiteUrl,
            TermsUrl = option.TermsUrl,
            PrivacyUrl = option.PrivacyUrl,
            LogoData = DecodeOptionalBase64(option.LogoBase64, "Bootstrap 品牌 Logo"),
            FaviconData = DecodeOptionalBase64(option.FaviconBase64, "Bootstrap 品牌 Favicon")
        };
    }

    /// <summary>解码可选 Base64 图片字段；为空返回 null，格式非法时抛出明确配置错误。</summary>
    private static byte[]? DecodeOptionalBase64(string? value, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        try
        {
            return Convert.FromBase64String(value.Trim());
        }
        catch (FormatException)
        {
            throw new InvalidOperationException($"{fieldName} 不是有效的 Base64 字符串。");
        }
    }

    /// <summary>确保租户内用户存在，不存在则创建并设置密码。</summary>
    private async Task EnsureUserAsync(Tenant tenant, string userName, string password, string? displayName, string? email, string? phoneNumber, string? role, bool isBackendAccount, bool mustChangePassword, CancellationToken cancellationToken)
    {
        var normalizedName = _userManager.NormalizeName(userName);
        var existing = await _dbContext.Users.FirstOrDefaultAsync(
            x => x.TenantId == tenant.Id && x.NormalizedUserName == normalizedName,
            cancellationToken);
        ApplicationRole? resolvedRole = null;
        if (!string.IsNullOrWhiteSpace(role))
            resolvedRole = await ResolveOrCreateRoleAsync(tenant, role, cancellationToken);
        var isConsoleRole = resolvedRole is not null && resolvedRole.Kind != RoleKind.TenantBusiness;

        if (existing is not null)
        {
            if (resolvedRole is not null)
                await EnsureUserRoleAsync(existing, resolvedRole, cancellationToken);
            // 已存在用户同步后台账号标记，保证历史管理员账号也受渠道隔离规则约束。
            var shouldBeBackend = isBackendAccount || isConsoleRole;
            if (shouldBeBackend && !existing.IsBackendAccount)
            {
                existing.IsBackendAccount = true;
                existing.UpdatedAt = DateTime.UtcNow;
                await _userManager.UpdateAsync(existing);
            }
            return;
        }

        var user = ApplicationUser.Create(tenant.Id, userName, displayName, email, phoneNumber);
        user.IsBackendAccount = isBackendAccount || isConsoleRole;
        user.MustChangePassword = mustChangePassword;
        var result = await _userManager.CreateAsync(user, password);
        if (!result.Succeeded)
        {
            var errors = string.Join("; ", result.Errors.Select(x => x.Description));
            throw new InvalidOperationException($"引导创建用户 {userName} 失败: {errors}");
        }
        if (resolvedRole is not null)
            await EnsureUserRoleAsync(user, resolvedRole, cancellationToken);
        _logger.LogInformation("引导创建用户: Code={Code}, UserName={UserName}", tenant.Code, userName);
    }

    /// <summary>
    /// 按租户解析引导配置中的角色名：优先匹配本租户已有角色（含自动补 tenant_/platform_ 前缀匹配预置角色），
    /// 找不到时按租户边界新建角色；不经过 RoleManager，避免全局角色名校验与跨租户重名冲突。
    /// </summary>
    private async Task<ApplicationRole> ResolveOrCreateRoleAsync(Tenant tenant, string role, CancellationToken cancellationToken)
    {
        var raw = role.Trim().ToLowerInvariant();
        var requiredPrefix = tenant.IsMaster ? AdminPermissions.PlatformPrefix : AdminPermissions.TenantPrefix;
        var prefixed = raw.StartsWith(requiredPrefix, StringComparison.Ordinal) ? raw : requiredPrefix + raw;
        var candidates = new[] { raw.ToUpperInvariant(), prefixed.ToUpperInvariant() };
        var existing = await _dbContext.Roles.FirstOrDefaultAsync(
            x => x.TenantId == tenant.Id && x.NormalizedName != null && candidates.Contains(x.NormalizedName),
            cancellationToken);
        if (existing is not null)
            return existing;

        var kind = tenant.IsMaster ? RoleKind.PlatformConsole : RoleKind.TenantBusiness;
        var created = ApplicationRole.Create(tenant.Id, prefixed, prefixed, kind, isSystem: false);
        _dbContext.Roles.Add(created);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return created;
    }

    /// <summary>确保用户已关联指定角色（按角色主键幂等写入 UserRoles，避免 Identity 按名称跨租户查找）。</summary>
    private async Task EnsureUserRoleAsync(ApplicationUser user, ApplicationRole role, CancellationToken cancellationToken)
    {
        var exists = await _dbContext.UserRoles.AnyAsync(x => x.UserId == user.Id && x.RoleId == role.Id, cancellationToken);
        if (exists)
            return;
        _dbContext.UserRoles.Add(new IdentityUserRole<Guid> { UserId = user.Id, RoleId = role.Id });
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <summary>确保 OpenIddict 客户端存在，不存在则按配置注册并写入租户归属。</summary>
    private async Task EnsureClientAsync(Tenant tenant, BootstrapClientOptions option, CancellationToken cancellationToken)
    {
        if (await _applicationManager.FindByClientIdAsync(option.ClientId, cancellationToken) is not null)
        {
            // 已存在客户端也确保策略同步，历史客户端补充渠道配置后重启即可生效。
            await EnsureClientPolicyAsync(tenant, option, cancellationToken);
            return;
        }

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
        await EnsureClientPolicyAsync(tenant, option, cancellationToken);
        _logger.LogInformation("引导创建客户端: Code={Code}, ClientId={ClientId}", tenant.Code, descriptor.ClientId);
    }

    /// <summary>确保客户端渠道策略存在并更新为配置值（Public/Admin/Service）。</summary>
    private async Task EnsureClientPolicyAsync(Tenant tenant, BootstrapClientOptions option, CancellationToken cancellationToken)
    {
        var channel = Enum.TryParse<ClientChannel>(option.Channel?.Trim(), true, out var parsedChannel)
            ? parsedChannel
            : ClientChannel.Public;
        var allowBackendAccounts = option.AllowBackendAccounts ?? (channel == ClientChannel.Admin);
        var policy = await _dbContext.TenantClientPolicies
            .FirstOrDefaultAsync(x => x.ClientId == option.ClientId, cancellationToken);
        if (policy is null)
        {
            _dbContext.TenantClientPolicies.Add(TenantClientPolicy.Create(tenant.Id, option.ClientId, channel, allowBackendAccounts));
        }
        else
        {
            policy.Update(channel, allowBackendAccounts);
        }
        await _dbContext.SaveChangesAsync(cancellationToken);
    }
}
