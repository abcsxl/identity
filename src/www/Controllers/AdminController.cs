using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Keys;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Roles;
using System.Runtime.CompilerServices;
using abcsxl.identity.Application.Auth.TenantManagement;
using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Auth.Users;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Application.Common;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.www.Models;
using abcsxl.identity.www.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Localization;

namespace abcsxl.identity.www.Controllers;

/// <summary>
/// 管理后台页面控制器（MVC 带 View）：首页、租户管理、Provider 配置、租户设置与审计日志。
/// </summary>
[Authorize(AuthenticationSchemes = "Identity.Application")]
public class AdminController : Controller
{
    private readonly IIdentityDirectory _directory;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IProviderScenarioRegistry _providerRegistry;
    private readonly IProviderConfigService _providerConfigService;
    private readonly ITenantSettingsService _settingsService;
    private readonly ITenantManagementService _tenantManagementService;
    private readonly ITenantProfileService _tenantProfileService;
    private readonly IAuditLogService _auditLogService;
    private readonly ITenantKeyService _tenantKeyService;
    private readonly ITenantSettingSchemaRegistry _schemaRegistry;
    private readonly IClientManagementService _clientManagementService;
    private readonly IScopeManagementService _scopeManagementService;
    private readonly IUserManagementService _userManagementService;
    private readonly IRoleManagementService _roleManagementService;
    private readonly IAdminAuthorizationService _adminAuthorizationService;
    private readonly IStringLocalizer<SharedResource> _L;
    private readonly IConfiguration _configuration;

    /// <summary>构造函数。</summary>
    public AdminController(
        IIdentityDirectory directory,
        UserManager<ApplicationUser> userManager,
        IProviderScenarioRegistry providerRegistry,
        IProviderConfigService providerConfigService,
        ITenantSettingsService settingsService,
        ITenantManagementService tenantManagementService,
        ITenantProfileService tenantProfileService,
        IAuditLogService auditLogService,
        ITenantKeyService tenantKeyService,
        ITenantSettingSchemaRegistry schemaRegistry,
        IClientManagementService clientManagementService,
        IScopeManagementService scopeManagementService,
        IUserManagementService userManagementService,
        IRoleManagementService roleManagementService,
        IAdminAuthorizationService adminAuthorizationService,
        IStringLocalizer<SharedResource> localizer,
        IConfiguration configuration)
    {
        _directory = directory;
        _userManager = userManager;
        _providerRegistry = providerRegistry;
        _providerConfigService = providerConfigService;
        _settingsService = settingsService;
        _tenantManagementService = tenantManagementService;
        _tenantProfileService = tenantProfileService;
        _auditLogService = auditLogService;
        _tenantKeyService = tenantKeyService;
        _schemaRegistry = schemaRegistry;
        _clientManagementService = clientManagementService;
        _scopeManagementService = scopeManagementService;
        _userManagementService = userManagementService;
        _roleManagementService = roleManagementService;
        _adminAuthorizationService = adminAuthorizationService;
        _L = localizer;
        _configuration = configuration;
    }

    /// <summary>
    /// 在执行管理台动作前预解析当前登录用户在本租户内持有的控制台权限，供布局菜单按权限显隐；
    /// 具体动作仍通过 ResolveTargetTenantAsync 按目标租户校验权限。
    /// </summary>
    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var appUser = await _userManager.GetUserAsync(User);
        if (appUser is not null)
        {
            Guid? pathTenantId = HttpContext.Items.TryGetValue("IdentityTenantId", out var raw) && raw is Guid pid ? pid : null;
            Guid? requestedTenantId = null;
            if (context.ActionArguments.TryGetValue("tenantId", out var tenantArg) && tenantArg is Guid requestedId)
                requestedTenantId = requestedId;
            var auth = await _adminAuthorizationService.ResolveAsync(appUser.Id, pathTenantId, requestedTenantId);
            ViewData["AdminPermissions"] = auth.Permissions;
            HttpContext.Items["AdminAuthPermissions"] = auth.Permissions;
            ViewData["IsPlatformConsole"] = auth.IsPlatform;
        }
        await next();
    }

    /// <summary>管理后台首页。</summary>
    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var user = await _userManager.GetUserAsync(User);
        var tenants = await _directory.GetTenantsAsync();
        var code = string.Empty;
        if (user is not null)
        {
            var tenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
            code = tenant?.Code ?? string.Empty;
        }

        var model = new AdminIndexViewModel
        {
            UserName = user?.UserName ?? string.Empty,
            DisplayName = user?.DisplayName ?? user?.UserName ?? string.Empty,
            Code = code,
            Tenants = tenants
        };
        return View(model);
    }

    /// <summary>Provider 场景配置页。</summary>
    [HttpGet]
    public async Task<IActionResult> Providers(Guid? tenantId, string? scenarioKey)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;

        var scenarios = _providerRegistry.GetAll();
        var selected = scenarios.FirstOrDefault(x => string.Equals(x.ScenarioKey, scenarioKey, StringComparison.OrdinalIgnoreCase))
            ?? scenarios.FirstOrDefault();
        var config = selected is null
            ? null
            : await _providerConfigService.GetAsync(targetTenant!.Id, selected.ScenarioKey);

        var model = new AdminProvidersViewModel
        {
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Scenarios = scenarios,
            SelectedScenario = selected,
            SelectedConfig = config,
            Message = TempData["ProviderMessage"] as string
        };
        return View(model);
    }

    /// <summary>保存 Provider 场景配置表单。</summary>
    [HttpPost("Admin/Providers/Save")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveProvider(ProviderConfigFormModel form)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(form.TenantId);
        if (error is not null)
            return error;

        var request = new ProviderConfigSaveRequest
        {
            IsEnabled = form.IsEnabled,
            SubjectType = form.SubjectType,
            PublicConfig = form.PublicConfig ?? new Dictionary<string, string?>(),
            SecretConfig = form.SecretConfig ?? new Dictionary<string, string?>(),
            ClearSecretFields = form.ClearSecretFields ?? new List<string>()
        };
        var result = await _providerConfigService.SaveAsync(targetTenant!.Id, form.ScenarioKey, request);
        if (result.Success)
        {
            await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "provider.config.save", "provider_config", form.ScenarioKey,
                $"保存场景配置，启用={result.Config?.IsEnabled}", HttpContext.Connection.RemoteIpAddress?.ToString());
        }
        TempData["ProviderMessage"] = result.Success
            ? result.Message
            : result.Message + " " + string.Join("；", result.Errors);
        return RedirectToAction(nameof(Providers), new { tenantId = targetTenant.Id, scenarioKey = form.ScenarioKey });
    }

    /// <summary>测试 Provider 配置表单按钮。</summary>
    [HttpPost("Admin/Providers/Test")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> TestProvider(Guid tenantId, string scenarioKey)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;

        var result = await _providerConfigService.TestAsync(targetTenant!.Id, scenarioKey);
        await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "provider.config.test", "provider_config", scenarioKey,
            $"测试配置，成功={result.Success}", HttpContext.Connection.RemoteIpAddress?.ToString());
        TempData["ProviderMessage"] = result.Success
            ? result.Message
            : result.Message + " " + string.Join("；", result.Errors);
        return RedirectToAction(nameof(Providers), new { tenantId = targetTenant.Id, scenarioKey });
    }

    /// <summary>平台管理员租户管理页（分页）。</summary>
    [HttpGet]
    public async Task<IActionResult> Tenants(int page = 1, int pageSize = 20)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await HasPlatformPermissionAsync(user, AdminPermissions.TenantsView))
            return Forbid();

        var (currentPage, size) = Paging.Normalize(page, pageSize);
        var all = await _directory.GetTenantsAsync();
        var model = new AdminTenantsViewModel
        {
            Tenants = all.OrderBy(x => x.CreatedAt).Skip((currentPage - 1) * size).Take(size).ToList(),
            Page = currentPage,
            PageSize = size,
            Total = all.Count,
            Message = TempData["TenantMessage"] as string,
            UserName = user.UserName ?? string.Empty
        };
        return View(model);
    }

    /// <summary>新建租户表单页。</summary>
    [HttpGet("Admin/Tenants/Create")]
    public async Task<IActionResult> CreateTenantPage()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await HasPlatformPermissionAsync(user, AdminPermissions.TenantsManage))
            return Forbid();
        return View("TenantForm", new AdminTenantFormViewModel { IsEdit = false });
    }

    /// <summary>编辑租户表单页。</summary>
    [HttpGet("Admin/Tenants/Edit/{tenantId:guid}")]
    public async Task<IActionResult> EditTenantPage(Guid tenantId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await HasPlatformPermissionAsync(user, AdminPermissions.TenantsManage))
            return Forbid();
        var tenants = await _directory.GetTenantsAsync();
        var tenant = tenants.FirstOrDefault(x => x.Id == tenantId);
        if (tenant is null)
            return NotFound();
        return View("TenantForm", new AdminTenantFormViewModel
        {
            IsEdit = true,
            TenantId = tenant.Id,
            Code = tenant.Code,
            DisplayName = tenant.DisplayName,
            Description = tenant.Description,
            IsEnabled = tenant.IsEnabled
        });
    }

    /// <summary>平台管理员创建租户表单（同时创建初始租户管理员）。</summary>
    [HttpPost("Admin/Tenants/Create")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CreateTenant(
        string? code,
        string displayName,
        string? description,
        string adminUserName,
        string adminPassword,
        string? adminDisplayName,
        string? adminEmail,
        string? adminPhoneNumber,
        bool mustChangePassword)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await HasPlatformPermissionAsync(user, AdminPermissions.TenantsManage))
            return Forbid();
        try
        {
            var result = await _tenantManagementService.CreateWithAdminAsync(new TenantCreateRequest
            {
                Code = code,
                DisplayName = displayName,
                Description = description,
                AdminUserName = adminUserName,
                AdminPassword = adminPassword,
                AdminDisplayName = adminDisplayName,
                AdminEmail = adminEmail,
                AdminPhoneNumber = adminPhoneNumber,
                MustChangePassword = mustChangePassword
            });
            var tenant = result.Tenant;
            await _auditLogService.WriteAsync(tenant.Id, user.Id, user.UserName, "tenant.create", "tenant", tenant.Id.ToString(),
                $"创建租户 {tenant.Code} 并创建初始租户管理员 {result.AdminUserName}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["TenantMessage"] = _L["Msg.TenantCreated", tenant.Code, result.AdminUserName].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["TenantMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Tenants));
    }

    /// <summary>平台管理员更新租户表单。</summary>
    [HttpPost("Admin/Tenants/Update")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> UpdateTenant(Guid tenantId, string displayName, string? description, bool isEnabled)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await HasPlatformPermissionAsync(user, AdminPermissions.TenantsManage))
            return Forbid();
        try
        {
            var tenant = await _tenantManagementService.UpdateAsync(tenantId, displayName ?? string.Empty, description, isEnabled);
            await _auditLogService.WriteAsync(tenant.Id, user.Id, user.UserName, "tenant.update", "tenant", tenant.Id.ToString(),
                $"更新租户 {tenant.Code}，启用={tenant.IsEnabled}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["TenantMessage"] = _L["Msg.TenantUpdated", tenant.Code].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["TenantMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Tenants));
    }

    /// <summary>租户资料（品牌）编辑页。</summary>
    [HttpGet]
    public async Task<IActionResult> Profile(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;

        var model = new AdminProfileViewModel
        {
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Profile = await _tenantProfileService.EnsureExistsAsync(targetTenant.Id),
            Message = TempData["ProfileMessage"] as string,
            ErrorMessage = TempData["ProfileError"] as string
        };
        return View(model);
    }

    /// <summary>保存租户资料（品牌配置、Logo 与 Favicon）。</summary>
    [HttpPost("Admin/Profile/Save")]
    [ValidateAntiForgeryToken]
    [RequestSizeLimit(1024 * 1024)]
    public async Task<IActionResult> SaveProfile(ProfileFormModel form)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(form.TenantId);
        if (error is not null)
            return error;

        try
        {
            var logoData = await ReadUploadedFileAsync(form.LogoFile, TenantProfileDefaults.MaxLogoBytes, "Logo");
            var faviconData = await ReadUploadedFileAsync(form.FaviconFile, TenantProfileDefaults.MaxFaviconBytes, "Favicon");
            var request = new TenantProfileUpdateRequest
            {
                BrandName = form.BrandName,
                PrimaryColor = form.PrimaryColor,
                BackgroundColor = form.BackgroundColor,
                ThemePreset = form.ThemePreset,
                SurfaceColor = form.SurfaceColor,
                TextColor = form.TextColor,
                BorderRadius = form.BorderRadius,
                LoginLayout = form.LoginLayout,
                LoginTitle = form.LoginTitle,
                LoginSubtitle = form.LoginSubtitle,
                FooterText = form.FooterText,
                SupportEmail = form.SupportEmail,
                SupportPhone = form.SupportPhone,
                WebsiteUrl = form.WebsiteUrl,
                TermsUrl = form.TermsUrl,
                PrivacyUrl = form.PrivacyUrl,
                LogoData = logoData,
                RemoveLogo = form.RemoveLogo,
                FaviconData = faviconData,
                RemoveFavicon = form.RemoveFavicon
            };
            await _tenantProfileService.UpdateAsync(targetTenant!.Id, request);
            await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "tenant.profile.update", "tenant_profile", targetTenant.Id.ToString(),
                "更新租户品牌资料", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["ProfileMessage"] = _L["Msg.ProfileSaved"].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["ProfileError"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Profile), new { tenantId = targetTenant!.Id });
    }

    /// <summary>读取上传的品牌图片文件；为空返回 null，超过上限时抛出认证业务异常。</summary>
    private static async Task<byte[]?> ReadUploadedFileAsync(IFormFile? file, int maxBytes, string label)
    {
        if (file is null || file.Length == 0)
            return null;
        if (file.Length > maxBytes)
            throw new AuthOperationException("BRANDING_ASSET_TOO_LARGE", $"{label} 文件不能超过 {maxBytes / 1024} KB。");
        using var stream = new MemoryStream();
        await file.CopyToAsync(stream);
        return stream.ToArray();
    }

    /// <summary>租户设置页。</summary>
    [HttpGet]
    public async Task<IActionResult> Settings(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;

        // 只展示当前用户拥有对应查看权限的设置命名空间，避免细粒度只读角色看到其他命名空间配置。
        var namespaces = _schemaRegistry.GetAll().Select(x => x.Namespace).Distinct()
            .Where(ns => HasCurrentPermission(AdminPermissions.SettingsNamespaceView(ns)))
            .ToList();
        if (namespaces.Count == 0)
            return Forbid();
        var groups = new List<TenantSettingGroupViewModel>();
        foreach (var ns in namespaces)
        {
            groups.Add(new TenantSettingGroupViewModel
            {
                Namespace = ns,
                Definitions = _schemaRegistry.GetNamespace(ns),
                Values = await _settingsService.GetNamespaceAsync(targetTenant!.Id, ns),
                Overrides = await _settingsService.GetTenantOverridesAsync(targetTenant.Id, ns),
                CanManage = HasCurrentPermission(AdminPermissions.SettingsNamespaceManage(ns))
            });
        }

        var model = new AdminSettingsViewModel
        {
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Groups = groups,
            Message = TempData["SettingsMessage"] as string
        };
        return View(model);
    }

    /// <summary>保存租户设置表单（按命名空间分组批量保存）。</summary>
    [HttpPost("Admin/Settings/Save")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveSettings(SettingsFormModel form)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(form.TenantId);
        if (error is not null)
            return error;
        var namespaces = _schemaRegistry.GetAll().Select(x => x.Namespace).Distinct().ToList();
        // 先收集表单中出现的命名空间并逐一校验管理权限，再统一保存，防止越权写入其他命名空间或保存一半后失败。
        var pending = new List<(string Namespace, Dictionary<string, string?> Values)>();
        foreach (var ns in namespaces)
        {
            var prefix = ns + ".";
            var values = new Dictionary<string, string?>();
            foreach (var pair in form.Values ?? new Dictionary<string, string?>())
            {
                if (pair.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    values[pair.Key[prefix.Length..]] = pair.Value;
            }
            if (values.Count == 0)
                continue;
            if (!HasCurrentPermission(AdminPermissions.SettingsNamespaceManage(ns)))
                return Forbid();
            pending.Add((ns, values));
        }
        if (pending.Count == 0)
        {
            TempData["SettingsMessage"] = _L["Msg.SettingsSaved"].Value;
            return RedirectToAction(nameof(Settings), new { tenantId = targetTenant!.Id });
        }
        try
        {
            foreach (var (ns, values) in pending)
            {
                await _settingsService.SaveNamespaceAsync(targetTenant!.Id, ns, values);
                await _auditLogService.WriteAsync(targetTenant!.Id, user?.Id, user?.UserName, "tenant.setting.update", "tenant_setting", ns,
                    $"更新配置命名空间 {ns}", HttpContext.Connection.RemoteIpAddress?.ToString());
            }
            TempData["SettingsMessage"] = _L["Msg.SettingsSaved"].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["SettingsMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Settings), new { tenantId = targetTenant!.Id });
    }

    /// <summary>重置指定命名空间的租户覆盖值。</summary>
    [HttpPost("Admin/Settings/Reset")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ResetSettings(Guid tenantId, string @namespace)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        // 重置属于命名空间级写操作，必须持有该命名空间的管理权限。
        if (string.IsNullOrWhiteSpace(@namespace) || !HasCurrentPermission(AdminPermissions.SettingsNamespaceManage(@namespace)))
            return Forbid();
        try
        {
            await _settingsService.DeleteNamespaceAsync(targetTenant!.Id, @namespace);
            await _auditLogService.WriteAsync(targetTenant!.Id, user?.Id, user?.UserName, "tenant.setting.reset", "tenant_setting", @namespace,
                $"重置配置命名空间 {@namespace}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["SettingsMessage"] = _L["Msg.SettingsReset", @namespace].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["SettingsMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Settings), new { tenantId = targetTenant!.Id });
    }

    /// <summary>租户密钥管理页。</summary>
    [HttpGet]
    public async Task<IActionResult> Keys(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        IReadOnlyList<TenantKeyInfo> keys;
        try
        {
            keys = await _tenantKeyService.ListAsync(targetTenant!.Id);
        }
        catch (AuthOperationException ex)
        {
            TempData["KeyMessage"] = LocalizedErrorText.From(_L, ex);
            keys = Array.Empty<TenantKeyInfo>();
        }
        var model = new AdminKeysViewModel
        {
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Keys = keys,
            Message = TempData["KeyMessage"] as string
        };
        return View(model);
    }

    /// <summary>生成新密钥并轮换为 Active。</summary>
    [HttpPost("Admin/Keys/Generate")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> GenerateKey(Guid tenantId, string purpose)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        if (!Enum.TryParse<TenantKeyPurpose>(purpose, true, out var parsedPurpose))
        {
            TempData["KeyMessage"] = _L["Msg.InvalidKeyPurpose"].Value;
            return RedirectToAction(nameof(Keys), new { tenantId = targetTenant!.Id });
        }
        try
        {
            var key = await _tenantKeyService.GenerateAsync(targetTenant!.Id, parsedPurpose, user?.Id, user?.UserName, HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["KeyMessage"] = _L["Msg.KeyGenerated", key.Kid, key.Purpose].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["KeyMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Keys), new { tenantId = targetTenant!.Id });
    }

    /// <summary>启用指定密钥。</summary>
    [HttpPost("Admin/Keys/Activate")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ActivateKey(Guid tenantId, string kid)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        await ExecuteKeyActionAsync(tenantId, async () =>
        {
            await _tenantKeyService.ActivateAsync(tenantId, kid, user?.Id, user?.UserName, HttpContext.Connection.RemoteIpAddress?.ToString());
            return true;
        }, "密钥已设为 Active。");
        return RedirectToAction(nameof(Keys), new { tenantId });
    }

    /// <summary>禁用指定密钥。</summary>
    [HttpPost("Admin/Keys/Disable")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DisableKey(Guid tenantId, string kid)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        await ExecuteKeyActionAsync(tenantId, async () =>
        {
            await _tenantKeyService.DisableAsync(tenantId, kid, user?.Id, user?.UserName, HttpContext.Connection.RemoteIpAddress?.ToString());
            return true;
        }, "密钥已禁用。");
        return RedirectToAction(nameof(Keys), new { tenantId });
    }

    /// <summary>删除指定密钥。</summary>
    [HttpPost("Admin/Keys/Delete")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteKey(Guid tenantId, string kid)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        await ExecuteKeyActionAsync(tenantId, async () =>
        {
            await _tenantKeyService.DeleteAsync(tenantId, kid, user?.Id, user?.UserName, HttpContext.Connection.RemoteIpAddress?.ToString());
            return true;
        }, "密钥已删除。");
        return RedirectToAction(nameof(Keys), new { tenantId });
    }

    /// <summary>执行密钥变更操作并记录页面提示。</summary>
    private async Task ExecuteKeyActionAsync(Guid tenantId, Func<Task<bool>> action, string successMessage)
    {
        try
        {
            await action();
            TempData["KeyMessage"] = successMessage;
        }
        catch (AuthOperationException ex)
        {
            TempData["KeyMessage"] = LocalizedErrorText.From(_L, ex);
        }
    }

    /// <summary>租户 Scope 管理页（分页）。</summary>
    [HttpGet]
    public async Task<IActionResult> Scopes(Guid? tenantId, string? keyword, int page = 1, int pageSize = 20)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var paged = await _scopeManagementService.ListAsync(targetTenant!.Id, keyword, page, pageSize);
        var model = new AdminScopesViewModel
        {
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Scopes = paged.Items,
            Keyword = keyword,
            Page = paged.Page,
            PageSize = paged.PageSize,
            Total = paged.Total,
            Message = TempData["ScopeMessage"] as string
        };
        return View(model);
    }

    /// <summary>新建 Scope 表单页。</summary>
    [HttpGet("Admin/Scopes/Create")]
    public async Task<IActionResult> CreateScopePage(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        return View("ScopeForm", new AdminScopeFormViewModel
        {
            IsEdit = false,
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants
        });
    }

    /// <summary>编辑 Scope 表单页。</summary>
    [HttpGet("Admin/Scopes/Edit")]
    public async Task<IActionResult> EditScopePage(Guid? tenantId, string name)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var paged = await _scopeManagementService.ListAsync(targetTenant!.Id, name, 1, Paging.MaxPageSize);
        var scope = paged.Items.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
        if (scope is null)
            return NotFound();
        return View("ScopeForm", new AdminScopeFormViewModel
        {
            IsEdit = true,
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Scope = scope
        });
    }

    /// <summary>保存租户 Scope 表单（originalName 为空表示新建）。</summary>
    [HttpPost("Admin/Scopes/Save")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveScope(Guid tenantId, string? originalName, string? name, string? displayName, string? description, string? audiences, bool isEnabled)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var audienceList = (audiences ?? string.Empty).Split(new[] { ',', ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            var request = new TenantScopeRequest { Name = name, DisplayName = displayName, Description = description, Audiences = audienceList, IsEnabled = isEnabled };
            if (string.IsNullOrWhiteSpace(originalName))
            {
                var created = await _scopeManagementService.CreateAsync(tenantId, request);
                await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "scope.create", "scope", created.Name, $"创建 Scope {created.Name}", HttpContext.Connection.RemoteIpAddress?.ToString());
                TempData["ScopeMessage"] = _L["Msg.ScopeCreated", created.Name].Value;
            }
            else
            {
                var updated = await _scopeManagementService.UpdateAsync(tenantId, originalName, request);
                await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "scope.update", "scope", updated.Name, $"更新 Scope {updated.Name}", HttpContext.Connection.RemoteIpAddress?.ToString());
                TempData["ScopeMessage"] = _L["Msg.ScopeUpdated", updated.Name].Value;
            }
        }
        catch (AuthOperationException ex)
        {
            TempData["ScopeMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Scopes), new { tenantId });
    }

    /// <summary>删除租户 Scope。</summary>
    [HttpPost("Admin/Scopes/Delete")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteScope(Guid tenantId, string name)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            await _scopeManagementService.DeleteAsync(tenantId, name);
            await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "scope.delete", "scope", name, $"删除 Scope {name}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["ScopeMessage"] = _L["Msg.ScopeDeleted", name].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["ScopeMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Scopes), new { tenantId });
    }

    /// <summary>租户客户端管理页（分页）。</summary>
    [HttpGet]
    public async Task<IActionResult> Clients(Guid? tenantId, string? keyword, int page = 1, int pageSize = 20)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var paged = await _clientManagementService.ListAsync(targetTenant!.Id, keyword, page, pageSize);
        var model = new AdminClientsViewModel
        {
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Clients = paged.Items,
            Keyword = keyword,
            Page = paged.Page,
            PageSize = paged.PageSize,
            Total = paged.Total,
            Message = TempData["ClientMessage"] as string
        };
        return View(model);
    }

    /// <summary>新建客户端表单页。</summary>
    [HttpGet("Admin/Clients/Create")]
    public async Task<IActionResult> CreateClientPage(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        return View("ClientForm", new AdminClientFormViewModel
        {
            IsEdit = false,
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants
        });
    }

    /// <summary>编辑客户端表单页。</summary>
    [HttpGet("Admin/Clients/Edit")]
    public async Task<IActionResult> EditClientPage(Guid? tenantId, string clientId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var paged = await _clientManagementService.ListAsync(targetTenant!.Id, clientId, 1, Paging.MaxPageSize);
        var client = paged.Items.FirstOrDefault(x => string.Equals(x.ClientId, clientId, StringComparison.OrdinalIgnoreCase));
        if (client is null)
            return NotFound();
        return View("ClientForm", new AdminClientFormViewModel
        {
            IsEdit = true,
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Client = client
        });
    }

    /// <summary>保存租户客户端表单（originalClientId 为空表示新建）。</summary>
    [HttpPost("Admin/Clients/Save")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveClient(
        Guid tenantId,
        string? originalClientId,
        string? clientId,
        string? displayName,
        string? clientType,
        string? channel,
        string? clientSecret,
        bool allowBackendAccounts,
        string? grantTypes,
        string? scopes,
        string? redirectUris,
        string? postLogoutUris,
        string? backchannelLogoutUri,
        string? frontchannelLogoutUri)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var request = new TenantClientRequest
            {
                ClientId = clientId,
                DisplayName = displayName,
                ClientType = clientType,
                Channel = channel,
                AllowBackendAccounts = allowBackendAccounts,
                ClientSecret = clientSecret,
                AllowedGrantTypes = SplitList(grantTypes),
                Scopes = SplitList(scopes),
                RedirectUris = SplitList(redirectUris),
                PostLogoutRedirectUris = SplitList(postLogoutUris),
                BackchannelLogoutUri = backchannelLogoutUri,
                FrontchannelLogoutUri = frontchannelLogoutUri
            };
            if (string.IsNullOrWhiteSpace(originalClientId))
            {
                var created = await _clientManagementService.CreateAsync(tenantId, request);
                await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "client.create", "client", created.ClientId, $"创建客户端 {created.ClientId}", HttpContext.Connection.RemoteIpAddress?.ToString());
                TempData["ClientMessage"] = _L["Msg.ClientCreated", created.ClientId].Value;
            }
            else
            {
                var updated = await _clientManagementService.UpdateAsync(tenantId, originalClientId, request);
                await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "client.update", "client", updated.ClientId, $"更新客户端 {updated.ClientId}", HttpContext.Connection.RemoteIpAddress?.ToString());
                TempData["ClientMessage"] = _L["Msg.ClientUpdated", updated.ClientId].Value;
            }
        }
        catch (AuthOperationException ex)
        {
            TempData["ClientMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Clients), new { tenantId });
    }

    /// <summary>删除租户客户端。</summary>
    [HttpPost("Admin/Clients/Delete")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteClient(Guid tenantId, string clientId)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            await _clientManagementService.DeleteAsync(tenantId, clientId);
            await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "client.delete", "client", clientId, $"删除客户端 {clientId}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["ClientMessage"] = _L["Msg.ClientDeleted", clientId].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["ClientMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Clients), new { tenantId });
    }

    /// <summary>租户用户管理页（分页）。</summary>
    [HttpGet]
    public async Task<IActionResult> Users(Guid? tenantId, string? keyword, int page = 1, int pageSize = 20)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var paged = await _userManagementService.ListAsync(targetTenant!.Id, keyword, page, pageSize);
        var model = new AdminUsersViewModel
        {
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Users = paged.Items,
            Keyword = keyword,
            Page = paged.Page,
            PageSize = paged.PageSize,
            Total = paged.Total,
            Message = TempData["UserMessage"] as string,
            CanManageUsers = HasCurrentPermission(AdminPermissions.UsersManage)
        };
        return View(model);
    }

    /// <summary>新建用户表单页。</summary>
    [HttpGet("Admin/Users/Create")]
    public async Task<IActionResult> CreateUserPage(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var canManageRoles = HasCurrentPermission(AdminPermissions.RolesManage);
        IReadOnlyList<RoleInfo> roles = canManageRoles ? await _roleManagementService.ListAsync(targetTenant!.Id) : Array.Empty<RoleInfo>();
        return View("UserCreate", new AdminUserCreateViewModel
        {
            TenantId = targetTenant!.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            AvailableRoles = roles,
            CanManageRoles = canManageRoles
        });
    }

    /// <summary>编辑用户资料表单页。</summary>
    [HttpGet("Admin/Users/Edit/{userId:guid}")]
    public async Task<IActionResult> EditUserPage(Guid? tenantId, Guid userId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var user = await _userManagementService.FindByIdAsync(targetTenant!.Id, userId);
        if (user is null)
            return NotFound();
        var canManageRoles = HasCurrentPermission(AdminPermissions.RolesManage);
        IReadOnlyList<RoleInfo> roles = canManageRoles ? await _roleManagementService.ListAsync(targetTenant.Id) : Array.Empty<RoleInfo>();
        return View("UserEdit", new AdminUserEditViewModel
        {
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            User = user,
            AvailableRoles = roles,
            CanManageRoles = canManageRoles,
            CanManageUsers = HasCurrentPermission(AdminPermissions.UsersManage)
        });
    }

    /// <summary>保存用户资料（展示名、邮箱、手机号）。</summary>
    [HttpPost("Admin/Users/Update")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> UpdateUser(Guid tenantId, Guid userId, string? displayName, string? email, string? phoneNumber, string[]? roles = null)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var updated = await _userManagementService.UpdateAsync(targetTenant!.Id, userId, new UpdateTenantUserRequest
            {
                DisplayName = displayName,
                Email = email,
                PhoneNumber = phoneNumber,
                // 只有持有角色管理权限的调用方才允许改写角色；否则传 null 保留原角色。
                Roles = HasCurrentPermission(AdminPermissions.RolesManage) ? (roles?.ToList() ?? new List<string>()) : null
            });
            await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "user.update", "user", userId.ToString(), $"更新用户 {updated.UserName}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["UserMessage"] = _L["Msg.UserUpdated", updated.UserName].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["UserMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Users), new { tenantId });
    }

    /// <summary>创建租户用户表单。</summary>
    [HttpPost("Admin/Users/Create")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CreateUser(Guid tenantId, string? userName, string? password, string? displayName, string? email, string? phoneNumber, string[]? roles, bool isBackendAccount, bool mustChangePassword)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            // 改动说明：密码留空时按目标租户的 defaultSuffix 配置生成默认密码，并强制首次登录改密。
            var effectivePassword = password;
            var forceChange = mustChangePassword;
            if (string.IsNullOrWhiteSpace(effectivePassword))
            {
                effectivePassword = DefaultPassword.FromUserName(userName, await GetDefaultPasswordSuffixAsync(targetTenant!.Id));
                forceChange = true;
            }
            var created = await _userManagementService.CreateAsync(tenantId, new CreateTenantUserRequest
            {
                UserName = userName,
                Password = effectivePassword,
                DisplayName = displayName,
                Email = email,
                PhoneNumber = phoneNumber,
                // 只有持有角色管理权限的调用方才允许指定角色。
                Roles = HasCurrentPermission(AdminPermissions.RolesManage) ? (roles?.ToList() ?? new List<string>()) : new List<string>(),
                IsBackendAccount = isBackendAccount,
                MustChangePassword = forceChange
            });
            await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "user.create", "user", created.Id.ToString(), $"创建用户 {created.UserName}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["UserMessage"] = string.IsNullOrWhiteSpace(password)
                ? _L["Msg.UserCreatedDefault", created.UserName, effectivePassword].Value
                : _L["Msg.UserCreated", created.UserName].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["UserMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Users), new { tenantId });
    }

    /// <summary>读取目标租户的默认密码后缀配置；缺失时返回 null，由默认密码规则回退到内置后缀。</summary>
    private async Task<string?> GetDefaultPasswordSuffixAsync(Guid tenantId)
    {
        var settings = await _settingsService.GetNamespaceAsync(tenantId, "password", HttpContext.RequestAborted);
        return settings.TryGetValue("defaultSuffix", out var suffix) ? suffix : null;
    }

    /// <summary>管理员把用户密码重置为默认密码（用户名，中文转全拼），并强制首次登录改密。</summary>
    [HttpPost("Admin/Users/ResetPassword")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ResetUserPassword(Guid tenantId, Guid userId)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var target = await _userManagementService.FindByIdAsync(tenantId, userId);
            if (target is null)
            {
                TempData["UserMessage"] = _L["Msg.UserNotFound"].Value;
                return RedirectToAction(nameof(Users), new { tenantId });
            }
            // 重置默认密码同样读取目标租户的默认密码后缀配置。
            var defaultPassword = DefaultPassword.FromUserName(target.UserName, await GetDefaultPasswordSuffixAsync(targetTenant!.Id));
            await _userManagementService.ResetPasswordAsync(tenantId, userId, defaultPassword, true);
            await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "user.reset_password", "user", userId.ToString(), "重置用户为默认密码", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["UserMessage"] = _L["Msg.PasswordReset", defaultPassword].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["UserMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Users), new { tenantId });
    }

    /// <summary>启用/禁用用户表单。</summary>
    [HttpPost("Admin/Users/SetEnabled")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SetUserEnabled(Guid tenantId, Guid userId, bool enabled)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            await _userManagementService.SetEnabledAsync(tenantId, userId, enabled);
            await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, enabled ? "user.enable" : "user.disable", "user", userId.ToString(), enabled ? "启用用户" : "禁用用户", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["UserMessage"] = enabled ? _L["Msg.UserEnabled"].Value : _L["Msg.UserDisabled"].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["UserMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Users), new { tenantId });
    }

    /// <summary>解锁用户表单。</summary>
    [HttpPost("Admin/Users/Unlock")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> UnlockUser(Guid tenantId, Guid userId)
    {
        var (user, _, _, _, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            await _userManagementService.UnlockAsync(tenantId, userId);
            await _auditLogService.WriteAsync(tenantId, user?.Id, user?.UserName, "user.unlock", "user", userId.ToString(), "解锁用户", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["UserMessage"] = _L["Msg.UserUnlocked"].Value;
        }
        catch (AuthOperationException ex)
        {
            TempData["UserMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Users), new { tenantId });
    }

    /// <summary>角色管理列表页（展示系统预置角色与租户业务角色及权限）。</summary>
    [HttpGet("Admin/Roles")]
    public async Task<IActionResult> Roles(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var rbacEnabled = targetTenant!.IsMaster || await _roleManagementService.IsRbacEnabledAsync(targetTenant.Id);
        var roles = await _roleManagementService.ListAsync(targetTenant.Id);
        var model = new AdminRolesViewModel
        {
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            IsMasterTenant = targetTenant.IsMaster,
            RbacEnabled = rbacEnabled,
            CanManageRoles = HasCurrentPermission(AdminPermissions.RolesManage),
            Tenants = tenants,
            Roles = roles,
            Message = TempData["RoleMessage"] as string
        };
        return View(model);
    }

    /// <summary>新建角色表单页。</summary>
    [HttpGet("Admin/Roles/Create")]
    public async Task<IActionResult> RoleCreatePage(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        if (!HasCurrentPermission(AdminPermissions.RolesManage))
            return Forbid();
        return View("RoleForm", BuildRoleFormModel(targetTenant!, isPlatformAdmin, null));
    }

    /// <summary>编辑角色表单页（系统预置角色只读展示，不可修改）。</summary>
    [HttpGet("Admin/Roles/Edit/{roleId:guid}")]
    public async Task<IActionResult> RoleEditPage(Guid? tenantId, Guid roleId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        var role = await _roleManagementService.GetAsync(targetTenant!.Id, roleId);
        if (role is null)
            return NotFound();
        return View("RoleForm", BuildRoleFormModel(targetTenant, isPlatformAdmin, role));
    }

    /// <summary>创建角色表单提交（平台租户创建平台控制台角色，普通租户创建带 tenant_ 前缀的业务角色）。</summary>
    [HttpPost("Admin/Roles/Create")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CreateRole(Guid tenantId, string? name, string? displayName, string? description, string[]? permissions)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var created = await _roleManagementService.CreateAsync(targetTenant!.Id, new RoleCreateRequest
            {
                Name = name,
                DisplayName = displayName,
                Description = description,
                Permissions = permissions?.ToList()
            });
            await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "role.create", "role", created.Id.ToString(), $"创建角色 {created.Name}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["RoleMessage"] = $"角色 {created.Name} 已创建。";
            return RedirectToAction(nameof(Roles), new { tenantId });
        }
        catch (AuthOperationException ex)
        {
            var model = BuildRoleFormModel(targetTenant!, IsPlatformAdminFromCurrent(), null);
            model.Role = new RoleInfo
            {
                Name = name ?? string.Empty,
                DisplayName = displayName ?? string.Empty,
                Description = description,
                Permissions = permissions ?? Array.Empty<string>()
            };
            ViewData["RoleFormError"] = LocalizedErrorText.From(_L, ex);
            return View("RoleForm", model);
        }
    }

    /// <summary>更新角色表单提交（系统预置角色只读；业务角色不保存控制台权限）。</summary>
    [HttpPost("Admin/Roles/Update")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> UpdateRole(Guid tenantId, Guid roleId, string? displayName, string? description, string[]? permissions)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var updated = await _roleManagementService.UpdateAsync(targetTenant!.Id, roleId, new RoleUpdateRequest
            {
                DisplayName = displayName,
                Description = description,
                Permissions = permissions?.ToList()
            });
            await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "role.update", "role", roleId.ToString(), $"更新角色 {updated.Name}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["RoleMessage"] = $"角色 {updated.Name} 已保存。";
        }
        catch (AuthOperationException ex)
        {
            TempData["RoleMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Roles), new { tenantId });
    }

    /// <summary>删除租户自定义角色表单提交（系统预置角色不可删除，关联用户角色同步解除）。</summary>
    [HttpPost("Admin/Roles/Delete")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteRole(Guid tenantId, Guid roleId)
    {
        var (user, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        try
        {
            var existing = await _roleManagementService.GetAsync(targetTenant!.Id, roleId);
            await _roleManagementService.DeleteAsync(targetTenant.Id, roleId);
            await _auditLogService.WriteAsync(targetTenant.Id, user?.Id, user?.UserName, "role.delete", "role", roleId.ToString(), $"删除角色 {existing?.Name ?? roleId.ToString()}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["RoleMessage"] = "角色已删除。";
        }
        catch (AuthOperationException ex)
        {
            TempData["RoleMessage"] = LocalizedErrorText.From(_L, ex);
        }
        return RedirectToAction(nameof(Roles), new { tenantId });
    }

    /// <summary>构造角色表单模型，按分组整理可分配控制台权限目录。</summary>
    private AdminRoleFormViewModel BuildRoleFormModel(Tenant targetTenant, bool isPlatformAdmin, RoleInfo? role)
    {
        var groups = AdminPermissions.Catalog
            .GroupBy(x => x.Group)
            .Select(g => new RolePermissionGroup
            {
                Group = g.Key,
                Permissions = g.ToList()
            })
            .ToList();
        return new AdminRoleFormViewModel
        {
            IsEdit = role is not null,
            TenantId = targetTenant.Id,
            TenantCode = targetTenant.Code,
            TenantDisplayName = targetTenant.DisplayName,
            IsPlatformAdmin = isPlatformAdmin,
            IsMasterTenant = targetTenant.IsMaster,
            Role = role,
            PermissionGroups = groups,
            PrefixHint = targetTenant.IsMaster ? AdminPermissions.PlatformPrefix : AdminPermissions.TenantPrefix,
            CanManage = HasCurrentPermission(AdminPermissions.RolesManage)
        };
    }

    /// <summary>读取当前用户是否属于平台控制台（表单回显用）。</summary>
    private bool IsPlatformAdminFromCurrent() => ViewData["IsPlatformConsole"] is bool value && value;

    /// <summary>判断当前请求已解析的控制台权限集合是否包含指定权限。</summary>
    private bool HasCurrentPermission(string permission)
    {
        var permissions = HttpContext.Items["AdminAuthPermissions"] as IReadOnlySet<string>;
        return permissions is not null && HasPermission(permissions, permission);
    }

    /// <summary>拆分逗号/分号/换行分隔的列表文本。</summary>
    private static List<string> SplitList(string? text)
    {
        return (text ?? string.Empty).Split(new[] { ',', ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    }

    /// <summary>审计日志页。动作筛选参数显式限定从查询串绑定，避免与路由中的 action 值冲突。</summary>
    [HttpGet]
    public async Task<IActionResult> Audit(Guid? tenantId, [FromQuery] string? action)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;
        Guid? queryTenantId = isPlatformAdmin ? targetTenant!.Id : targetTenant!.Id;
        var logs = await _auditLogService.QueryAsync(queryTenantId, action, 100);
        var model = new AdminAuditViewModel
        {
            TenantId = queryTenantId,
            Action = action,
            IsPlatformAdmin = isPlatformAdmin,
            Tenants = tenants,
            Logs = logs
        };
        return View(model);
    }

    /// <summary>按当前动作映射所需权限编码（特殊处理设置命名空间通配）。</summary>
    private static string? GetRequiredPermission(string action)
    {
        return action switch
        {
            "Providers" => AdminPermissions.ProvidersView,
            "SaveProvider" or "TestProvider" => AdminPermissions.ProvidersManage,
            "Tenants" or "CreateTenantPage" or "EditTenantPage" => AdminPermissions.TenantsView,
            "CreateTenant" or "UpdateTenant" => AdminPermissions.TenantsManage,
            "Profile" => AdminPermissions.BrandView,
            "SaveProfile" => AdminPermissions.BrandManage,
            "Settings" => "settings.*.view",
            "SaveSettings" or "ResetSettings" => "settings.*.manage",
            "Keys" => AdminPermissions.KeysView,
            "GenerateKey" or "ActivateKey" or "DisableKey" or "DeleteKey" => AdminPermissions.KeysManage,
            "Scopes" or "CreateScopePage" or "EditScopePage" => AdminPermissions.ScopesView,
            "SaveScope" or "DeleteScope" => AdminPermissions.ScopesManage,
            "Clients" or "CreateClientPage" or "EditClientPage" => AdminPermissions.ClientsView,
            "SaveClient" or "DeleteClient" => AdminPermissions.ClientsManage,
            "Users" or "EditUserPage" => AdminPermissions.UsersView,
            "CreateUserPage" or "UpdateUser" or "CreateUser" or "ResetUserPassword" or "SetUserEnabled" or "UnlockUser" => AdminPermissions.UsersManage,
            "Roles" or "RoleCreatePage" or "RoleEditPage" => AdminPermissions.RolesView,
            "CreateRole" or "UpdateRole" or "DeleteRole" => AdminPermissions.RolesManage,
            "Audit" => AdminPermissions.AuditView,
            _ => null
        };
    }

    /// <summary>判断权限集合是否满足所需权限（支持 settings.*.view/manage 通配）。</summary>
    private static bool HasPermission(IReadOnlySet<string> permissions, string permission)
    {
        if (permission == "settings.*.view")
            return permissions.Any(x => x.StartsWith("settings.", StringComparison.Ordinal) && x.EndsWith(".view", StringComparison.Ordinal));
        if (permission == "settings.*.manage")
            return permissions.Any(x => x.StartsWith("settings.", StringComparison.Ordinal) && x.EndsWith(".manage", StringComparison.Ordinal));
        return permissions.Contains(permission);
    }

    /// <summary>校验当前用户是否为平台控制台且具备指定权限。</summary>
    private async Task<bool> HasPlatformPermissionAsync(ApplicationUser user, string permission)
    {
        var result = await _adminAuthorizationService.ResolveAsync(user.Id, null, null);
        return result.Status == AdminAuthorizationStatus.Ok && result.IsPlatform && HasPermission(result.Permissions, permission);
    }

    /// <summary>解析当前用户可操作的目标租户并校验控制台权限与租户隔离。</summary>
    private async Task<(ApplicationUser? User, IReadOnlyList<Tenant> Tenants, bool IsPlatformAdmin, Tenant? TargetTenant, IActionResult? Error)> ResolveTargetTenantAsync(
        Guid? requestedTenantId,
        [CallerMemberName] string action = "")
    {
        var appUser = await _userManager.GetUserAsync(User);
        if (appUser is null)
            return (null, Array.Empty<Tenant>(), false, null, Challenge());

        Guid? pathTenantId = HttpContext.Items.TryGetValue("IdentityTenantId", out var pathTenantRaw) && pathTenantRaw is Guid pid ? pid : null;
        var auth = await _adminAuthorizationService.ResolveAsync(appUser.Id, pathTenantId, requestedTenantId);
        HttpContext.Items["AdminAuthPermissions"] = auth.Permissions;
        ViewData["AdminPermissions"] = auth.Permissions;
        switch (auth.Status)
        {
            case AdminAuthorizationStatus.Unauthorized:
                return (null, Array.Empty<Tenant>(), false, null, Challenge());
            case AdminAuthorizationStatus.Forbidden:
                return (auth.User, auth.VisibleTenants, auth.IsPlatform, null, Forbid());
            case AdminAuthorizationStatus.TenantNotFound:
                return (auth.User, auth.VisibleTenants, auth.IsPlatform, null, NotFound());
            default:
                break;
        }

        var required = GetRequiredPermission(action);
        if (required is not null && !HasPermission(auth.Permissions, required))
            return (auth.User, auth.VisibleTenants, auth.IsPlatform, null, Forbid());

        return (auth.User, auth.VisibleTenants, auth.IsPlatform, auth.TargetTenant, null);
    }
}
