using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.www.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace abcsxl.identity.www.Controllers;

/// <summary>
/// 管理后台页面控制器（MVC 带 View）：首页、租户列表与 Provider 配置页。
/// </summary>
[Authorize(AuthenticationSchemes = "Identity.Application")]
public class AdminController : Controller
{
    private readonly IIdentityDirectory _directory;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IProviderScenarioRegistry _providerRegistry;
    private readonly IProviderConfigService _providerConfigService;

    /// <summary>构造函数。</summary>
    public AdminController(
        IIdentityDirectory directory,
        UserManager<ApplicationUser> userManager,
        IProviderScenarioRegistry providerRegistry,
        IProviderConfigService providerConfigService)
    {
        _directory = directory;
        _userManager = userManager;
        _providerRegistry = providerRegistry;
        _providerConfigService = providerConfigService;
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
        var (user, tenants, isPlatformAdmin, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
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
        var (_, _, _, targetTenant, error) = await ResolveTargetTenantAsync(form.TenantId);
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
        var (_, _, _, targetTenant, error) = await ResolveTargetTenantAsync(tenantId);
        if (error is not null)
            return error;

        var result = await _providerConfigService.TestAsync(targetTenant!.Id, scenarioKey);
        TempData["ProviderMessage"] = result.Success
            ? result.Message
            : result.Message + " " + string.Join("；", result.Errors);
        return RedirectToAction(nameof(Providers), new { tenantId = targetTenant.Id, scenarioKey });
    }

    /// <summary>解析当前用户可操作的目标租户并校验租户隔离。</summary>
    private async Task<(ApplicationUser? User, IReadOnlyList<Tenant> Tenants, bool IsPlatformAdmin, Tenant? TargetTenant, IActionResult? Error)> ResolveTargetTenantAsync(Guid? requestedTenantId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return (null, Array.Empty<Tenant>(), false, null, Challenge());

        var tenants = await _directory.GetTenantsAsync();
        var ownTenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
        if (ownTenant is null)
            return (user, tenants, false, null, Forbid());

        var isPlatformAdmin = string.Equals(ownTenant.Realm, "system", StringComparison.OrdinalIgnoreCase);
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
