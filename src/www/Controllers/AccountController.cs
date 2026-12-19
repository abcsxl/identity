using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.www.Models;
using abcsxl.identity.www.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Localization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Localization;

namespace abcsxl.identity.www.Controllers;

/// <summary>
/// 登录页与本地会话控制器（MVC 带 View）。
/// </summary>
public class AccountController : Controller
{
    private readonly IIdentityDirectory _directory;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ITenantSettingsService _settingsService;
    private readonly ITenantBrandingResolver _brandingResolver;
    private readonly ILogger<AccountController> _logger;
    private readonly IStringLocalizer<SharedResource> _L;

    /// <summary>构造函数。</summary>
    public AccountController(
        IIdentityDirectory directory,
        SignInManager<ApplicationUser> signInManager,
        UserManager<ApplicationUser> userManager,
        ITenantSettingsService settingsService,
        ITenantBrandingResolver brandingResolver,
        ILogger<AccountController> logger,
        IStringLocalizer<SharedResource> localizer)
    {
        _directory = directory;
        _signInManager = signInManager;
        _userManager = userManager;
        _settingsService = settingsService;
        _brandingResolver = brandingResolver;
        _logger = logger;
        _L = localizer;
    }

    /// <summary>切换界面语言（写入文化 Cookie 后返回原页面）。</summary>
    [HttpGet]
    [AllowAnonymous]
    public IActionResult SetCulture(string culture, string? returnUrl)
    {
        if (culture is "en" or "zh-Hans")
        {
            Response.Cookies.Append(
                CookieRequestCultureProvider.DefaultCookieName,
                CookieRequestCultureProvider.MakeCookieValue(new RequestCulture(culture)),
                new CookieOptions { Expires = DateTimeOffset.UtcNow.AddYears(1), IsEssential = true, Path = "/" });
        }
        if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
            return LocalRedirect(returnUrl);
        return RedirectToAction(nameof(Login));
    }

    /// <summary>展示登录页；OIDC 授权请求会带 returnUrl 按客户端解析租户。</summary>
    [HttpGet]
    public async Task<IActionResult> Login(string? returnUrl = null)
    {
        var model = await BuildLoginModelAsync(returnUrl);
        return View(model);
    }

    /// <summary>处理用户名密码登录并写入 Identity Cookie。</summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(LoginViewModel model)
    {
        if (model.TenantId == Guid.Empty || string.IsNullOrWhiteSpace(model.UserName) || string.IsNullOrWhiteSpace(model.Password))
        {
            model.ErrorMessage = _L["AuthError.UserPasswordRequired"];
            await FillTenantInfoAsync(model);
            return View(model);
        }

        var user = await _directory.FindUserByNameAsync(model.TenantId, model.UserName.Trim());
        if (user is null || !user.IsEnabled)
        {
            model.ErrorMessage = _L["AuthError.InvalidCredentials"];
            await FillTenantInfoAsync(model);
            return View(model);
        }

        var result = await _signInManager.PasswordSignInAsync(user, model.Password, model.RememberMe, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            _logger.LogWarning("登录失败: Code={Code}, UserName={UserName}", model.Code, model.UserName);
            model.ErrorMessage = result.IsLockedOut ? _L["AuthError.AccountLocked"] : _L["AuthError.InvalidCredentials"];
            await FillTenantInfoAsync(model);
            return View(model);
        }

        user.LastLoginAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);

        // 首次登录强制改密：管理员创建/重置密码的账号需先完成改密再进入后台。
        if (await IsPasswordChangeRequiredAsync(user))
            return RedirectToAction(nameof(ChangePassword), new { returnUrl = model.ReturnUrl });

        if (!string.IsNullOrWhiteSpace(model.ReturnUrl) && Url.IsLocalUrl(model.ReturnUrl))
            return LocalRedirect(model.ReturnUrl);

        // 租户级入口登录后保持在 /tenants/{code}/Admin 下，避免跳回根路径丢失租户上下文。
        if (!string.IsNullOrEmpty(Request.PathBase.Value))
            return LocalRedirect(Request.PathBase.Value + "/Admin");
        return RedirectToAction("Index", "Admin");
    }

    /// <summary>当前登录账号信息页（只读）。</summary>
    [HttpGet]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    public async Task<IActionResult> Profile()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var tenants = await _directory.GetTenantsAsync();
        var tenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
        var roles = await _userManager.GetRolesAsync(user);
        return View(new AccountProfileViewModel
        {
            UserName = user.UserName ?? string.Empty,
            DisplayName = user.DisplayName,
            Email = user.Email,
            PhoneNumber = user.PhoneNumber,
            TenantCode = tenant?.Code ?? string.Empty,
            TenantDisplayName = tenant?.DisplayName ?? string.Empty,
            Roles = roles.ToList(),
            IsBackendAccount = user.IsBackendAccount,
            MustChangePassword = user.MustChangePassword,
            LastLoginAt = user.LastLoginAt,
            Message = TempData["ProfileMessage"] as string
        });
    }

    /// <summary>更新当前账号的展示名与头像地址。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> UpdateProfile(string? displayName, string? avatarUrl)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        user.DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim();
        user.AvatarUrl = string.IsNullOrWhiteSpace(avatarUrl) ? null : avatarUrl.Trim();
        user.UpdatedAt = DateTime.UtcNow;
        var result = await _userManager.UpdateAsync(user);
        TempData["ProfileMessage"] = result.Succeeded
            ? _L["Msg.AccountProfileUpdated"].Value
            : _L["AuthError.UpdateFailed", string.Join(_L["Common.ErrorSeparator"], result.Errors.Select(x => x.Description))].Value;
        return RedirectToAction(nameof(Profile));
    }

    /// <summary>展示修改密码页（登录后访问）。</summary>
    [HttpGet]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    public async Task<IActionResult> ChangePassword(string? returnUrl = null)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var model = new ChangePasswordViewModel
        {
            ReturnUrl = returnUrl,
            IsRequired = await IsPasswordChangeRequiredAsync(user)
        };
        return View(model);
    }

    /// <summary>处理修改密码表单，成功后清除 MustChangePassword 并刷新登录 Cookie。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var isRequired = await IsPasswordChangeRequiredAsync(user);
        model.IsRequired = isRequired;

        if (string.IsNullOrWhiteSpace(model.CurrentPassword) || string.IsNullOrWhiteSpace(model.NewPassword))
        {
            model.ErrorMessage = _L["AuthError.CurrentNewRequired"];
            return View(model);
        }
        if (!string.Equals(model.NewPassword, model.ConfirmPassword, StringComparison.Ordinal))
        {
            model.ErrorMessage = _L["AuthError.PasswordMismatch"];
            return View(model);
        }

        var result = await _userManager.ChangePasswordAsync(user, model.CurrentPassword, model.NewPassword);
        if (!result.Succeeded)
        {
            model.ErrorMessage = _L["AuthError.ChangePasswordFailed", string.Join(_L["Common.ErrorSeparator"], result.Errors.Select(x => x.Description))];
            return View(model);
        }

        user.MustChangePassword = false;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
        await _signInManager.RefreshSignInAsync(user);

        if (!string.IsNullOrWhiteSpace(model.ReturnUrl) && Url.IsLocalUrl(model.ReturnUrl))
            return LocalRedirect(model.ReturnUrl);
        if (!string.IsNullOrEmpty(Request.PathBase.Value))
            return LocalRedirect(Request.PathBase.Value + "/Admin");
        return RedirectToAction("Index", "Admin");
    }

    /// <summary>判断当前账号是否仍受首次登录强制改密约束。</summary>
    private async Task<bool> IsPasswordChangeRequiredAsync(ApplicationUser user)
    {
        if (!user.MustChangePassword)
            return false;
        var settings = await _settingsService.GetNamespaceAsync(user.TenantId, "password");
        return !settings.TryGetValue("forceChangeOnFirstLogin", out var raw) || !bool.TryParse(raw, out var value) || value;
    }

    /// <summary>访问拒绝页。</summary>
    [HttpGet]
    public IActionResult Denied()
    {
        return View();
    }

    /// <summary>退出本地登录会话。</summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await _signInManager.SignOutAsync();
        // 改动说明：与 OIDC 登出端点一致，兼容清理旧版本可能写入租户路径下的会话 Cookie。
        IdentitySessionCookieCleaner.DeleteLegacyPathBaseCookie(HttpContext);
        return RedirectToAction(nameof(Login));
    }

    /// <summary>根据 returnUrl 中的客户端解析租户，构造登录页模型。</summary>
    private async Task<LoginViewModel> BuildLoginModelAsync(string? returnUrl)
    {
        var model = new LoginViewModel { ReturnUrl = returnUrl };
        var tenant = await ResolveTenantAsync(returnUrl);
        if (tenant is null)
        {
            model.ErrorMessage = _L["AuthError.TenantNotFound"];
            return model;
        }

        model.TenantId = tenant.Id;
        model.Code = tenant.Code;
        model.DisplayName = tenant.DisplayName;
        model.Branding = await _brandingResolver.ResolveForTenantAsync(tenant);
        HttpContext.Items["TenantBranding"] = model.Branding;
        return model;
    }

    /// <summary>刷新模型中的租户信息与品牌信息。</summary>
    private async Task FillTenantInfoAsync(LoginViewModel model)
    {
        var tenant = await ResolveTenantAsync(model.ReturnUrl);
        if (tenant is not null)
        {
            model.TenantId = tenant.Id;
            model.Code = tenant.Code;
            model.DisplayName = tenant.DisplayName;
            model.Branding = await _brandingResolver.ResolveForTenantAsync(tenant);
            HttpContext.Items["TenantBranding"] = model.Branding;
        }
    }

    /// <summary>解析登录请求归属租户：有 client_id 时按客户端所属租户，否则回退系统租户。</summary>
    private async Task<Tenant?> ResolveTenantAsync(string? returnUrl)
    {
        // 租户级管理入口（/tenants/{code}/...）优先按路径上下文解析租户，供租户管理员登录本租户管理台。
        if (HttpContext.Items.TryGetValue("IdentityTenantCode", out var pathTenantCode) && pathTenantCode is string code && !string.IsNullOrWhiteSpace(code))
        {
            var pathTenant = await _directory.FindTenantByCodeAsync(code);
            if (pathTenant is not null)
                return pathTenant;
        }

        string? clientId = null;
        if (!string.IsNullOrWhiteSpace(returnUrl))
        {
            var queryIndex = returnUrl.IndexOf('?');
            if (queryIndex >= 0)
            {
                var query = QueryHelpers.ParseQuery(returnUrl[queryIndex..]);
                if (query.TryGetValue("client_id", out var clientIdValue))
                    clientId = clientIdValue.ToString();
            }
        }

        if (!string.IsNullOrWhiteSpace(clientId))
        {
            var tenantId = await _directory.FindTenantIdByClientIdAsync(clientId);
            if (tenantId.HasValue)
            {
                var tenants = await _directory.GetTenantsAsync();
                return tenants.FirstOrDefault(x => x.Id == tenantId.Value);
            }
            return null;
        }

        return await _directory.FindTenantByCodeAsync("system");
    }
}
