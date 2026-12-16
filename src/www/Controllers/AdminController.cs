using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Keys;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.TenantManagement;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.www.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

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
    private readonly IAuditLogService _auditLogService;
    private readonly ITenantKeyService _tenantKeyService;
    private readonly ITenantSettingSchemaRegistry _schemaRegistry;

    /// <summary>构造函数。</summary>
    public AdminController(
        IIdentityDirectory directory,
        UserManager<ApplicationUser> userManager,
        IProviderScenarioRegistry providerRegistry,
        IProviderConfigService providerConfigService,
        ITenantSettingsService settingsService,
        ITenantManagementService tenantManagementService,
        IAuditLogService auditLogService,
        ITenantKeyService tenantKeyService,
        ITenantSettingSchemaRegistry schemaRegistry)
    {
        _directory = directory;
        _userManager = userManager;
        _providerRegistry = providerRegistry;
        _providerConfigService = providerConfigService;
        _settingsService = settingsService;
        _tenantManagementService = tenantManagementService;
        _auditLogService = auditLogService;
        _tenantKeyService = tenantKeyService;
        _schemaRegistry = schemaRegistry;
    }

    /// <summary>管理后台首页。</summary>
    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var user = await _userManager.GetUserAsync(User);
        var tenants = await _directory.GetTenantsAsync();
        var realm = string.Empty;
        if (user is not null)
        {
            var tenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
            realm = tenant?.Realm ?? string.Empty;
        }

        var model = new AdminIndexViewModel
        {
            UserName = user?.UserName ?? string.Empty,
            DisplayName = user?.DisplayName ?? user?.UserName ?? string.Empty,
            Realm = realm,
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
            TenantRealm = targetTenant.Realm,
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

    /// <summary>平台管理员租户管理页。</summary>
    [HttpGet]
    public async Task<IActionResult> Tenants()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await _userManager.IsInRoleAsync(user, "platform_admin"))
            return Forbid();

        var model = new AdminTenantsViewModel
        {
            Tenants = await _directory.GetTenantsAsync(),
            Message = TempData["TenantMessage"] as string,
            UserName = user.UserName ?? string.Empty
        };
        return View(model);
    }

    /// <summary>平台管理员创建租户表单。</summary>
    [HttpPost("Admin/Tenants/Create")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> CreateTenant(string realm, string displayName, string? description)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        if (!await _userManager.IsInRoleAsync(user, "platform_admin"))
            return Forbid();
        try
        {
            var tenant = await _tenantManagementService.CreateAsync(realm ?? string.Empty, displayName ?? string.Empty, description);
            await _auditLogService.WriteAsync(tenant.Id, user.Id, user.UserName, "tenant.create", "tenant", tenant.Id.ToString(),
                $"创建租户 {tenant.Realm}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["TenantMessage"] = $"租户 {tenant.Realm} 已创建。";
        }
        catch (AuthOperationException ex)
        {
            TempData["TenantMessage"] = ex.Message;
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
        if (!await _userManager.IsInRoleAsync(user, "platform_admin"))
            return Forbid();
        try
        {
            var tenant = await _tenantManagementService.UpdateAsync(tenantId, displayName ?? string.Empty, description, isEnabled);
            await _auditLogService.WriteAsync(tenant.Id, user.Id, user.UserName, "tenant.update", "tenant", tenant.Id.ToString(),
                $"更新租户 {tenant.Realm}，启用={tenant.IsEnabled}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["TenantMessage"] = $"租户 {tenant.Realm} 已更新。";
        }
        catch (AuthOperationException ex)
        {
            TempData["TenantMessage"] = ex.Message;
        }
        return RedirectToAction(nameof(Tenants));
    }

    /// <summary>租户设置页。</summary>
    [HttpGet]
    public async Task<IActionResult> Settings(Guid? tenantId)
    {
        var (_, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;

        var namespaces = _schemaRegistry.GetAll().Select(x => x.Namespace).Distinct().ToList();
        var groups = new List<TenantSettingGroupViewModel>();
        foreach (var ns in namespaces)
        {
            groups.Add(new TenantSettingGroupViewModel
            {
                Namespace = ns,
                Definitions = _schemaRegistry.GetNamespace(ns),
                Values = await _settingsService.GetNamespaceAsync(targetTenant!.Id, ns),
                Overrides = await _settingsService.GetTenantOverridesAsync(targetTenant.Id, ns)
            });
        }

        var model = new AdminSettingsViewModel
        {
            TenantId = targetTenant!.Id,
            TenantRealm = targetTenant.Realm,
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
        try
        {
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
                await _settingsService.SaveNamespaceAsync(targetTenant!.Id, ns, values);
                await _auditLogService.WriteAsync(targetTenant!.Id, user?.Id, user?.UserName, "tenant.setting.update", "tenant_setting", ns,
                    $"更新配置命名空间 {ns}", HttpContext.Connection.RemoteIpAddress?.ToString());
            }
            TempData["SettingsMessage"] = "设置已保存。";
        }
        catch (AuthOperationException ex)
        {
            TempData["SettingsMessage"] = ex.Message;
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
        try
        {
            await _settingsService.DeleteNamespaceAsync(targetTenant!.Id, @namespace);
            await _auditLogService.WriteAsync(targetTenant!.Id, user?.Id, user?.UserName, "tenant.setting.reset", "tenant_setting", @namespace,
                $"重置配置命名空间 {@namespace}", HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["SettingsMessage"] = $"{@namespace} 已恢复默认。";
        }
        catch (AuthOperationException ex)
        {
            TempData["SettingsMessage"] = ex.Message;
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
            TempData["KeyMessage"] = ex.Message;
            keys = Array.Empty<TenantKeyInfo>();
        }
        var model = new AdminKeysViewModel
        {
            TenantId = targetTenant!.Id,
            TenantRealm = targetTenant.Realm,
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
            TempData["KeyMessage"] = "无效的密钥用途。";
            return RedirectToAction(nameof(Keys), new { tenantId = targetTenant!.Id });
        }
        try
        {
            var key = await _tenantKeyService.GenerateAsync(targetTenant!.Id, parsedPurpose, user?.Id, user?.UserName, HttpContext.Connection.RemoteIpAddress?.ToString());
            TempData["KeyMessage"] = $"已生成并启用新密钥：{key.Kid}（{key.Purpose}）。";
        }
        catch (AuthOperationException ex)
        {
            TempData["KeyMessage"] = ex.Message;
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
            TempData["KeyMessage"] = ex.Message;
        }
    }

    /// <summary>审计日志页。</summary>
    [HttpGet]
    public async Task<IActionResult> Audit(Guid? tenantId, string? action)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var tenants = await _directory.GetTenantsAsync();
        var isPlatformAdmin = await _userManager.IsInRoleAsync(user, "platform_admin");
        var isTenantAdmin = await _userManager.IsInRoleAsync(user, "tenant_admin");
        if (!isPlatformAdmin && !isTenantAdmin)
            return Forbid();
        Guid? queryTenantId = isPlatformAdmin ? tenantId : user.TenantId;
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

    /// <summary>解析当前用户可操作的目标租户并校验角色与租户隔离。</summary>
    private async Task<(ApplicationUser? User, IReadOnlyList<Tenant> Tenants, bool IsPlatformAdmin, Tenant? TargetTenant, IActionResult? Error)> ResolveTargetTenantAsync(Guid? requestedTenantId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return (null, Array.Empty<Tenant>(), false, null, Challenge());

        var tenants = await _directory.GetTenantsAsync();
        var ownTenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
        if (ownTenant is null)
            return (user, tenants, false, null, Forbid());

        var isPlatformAdmin = await _userManager.IsInRoleAsync(user, "platform_admin");
        var isTenantAdmin = await _userManager.IsInRoleAsync(user, "tenant_admin");
        if (!isPlatformAdmin && !isTenantAdmin)
            return (user, tenants, false, null, Forbid());

        if (!isPlatformAdmin)
        {
            if (requestedTenantId.HasValue && requestedTenantId.Value != user.TenantId)
                return (user, tenants, false, null, Forbid());
            return (user, tenants, false, ownTenant, null);
        }

        var targetId = requestedTenantId ?? user.TenantId;
        var target = tenants.FirstOrDefault(x => x.Id == targetId);
        return target is null
            ? (user, tenants, true, null, NotFound())
            : (user, tenants, true, target, null);
    }
}
