using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.Logout;
using abcsxl.identity.Application.Auth.Sessions;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.www.Models;
using abcsxl.identity.www.Services;
using Microsoft.AspNetCore.Antiforgery;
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
    private readonly IUserSessionService _sessionService;
    private readonly ILogoutNotificationService _logoutNotifications;
    private readonly ILogoutNotificationQueue _logoutQueue;
    private readonly IAntiforgery _antiforgery;

    /// <summary>构造函数。</summary>
    public AccountController(
        IIdentityDirectory directory,
        SignInManager<ApplicationUser> signInManager,
        UserManager<ApplicationUser> userManager,
        ITenantSettingsService settingsService,
        ITenantBrandingResolver brandingResolver,
        ILogger<AccountController> logger,
        IStringLocalizer<SharedResource> localizer,
        IUserSessionService sessionService,
        ILogoutNotificationService logoutNotifications,
        ILogoutNotificationQueue logoutQueue,
        IAntiforgery antiforgery)
    {
        _directory = directory;
        _signInManager = signInManager;
        _userManager = userManager;
        _settingsService = settingsService;
        _brandingResolver = brandingResolver;
        _logger = logger;
        _L = localizer;
        _sessionService = sessionService;
        _logoutNotifications = logoutNotifications;
        _logoutQueue = logoutQueue;
        _antiforgery = antiforgery;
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
    public async Task<IActionResult> Login(LoginViewModel model)
    {
        // 登录页可能在已持有登录会话的浏览器里被重复提交（旧标签页、后退页或首次跳转尚未完成时再次点击），
        // 防伪令牌绑定的是页面生成时的匿名身份；先按当前身份校验，失败时退回匿名身份复核。
        if (!await _antiforgery.ValidateLoginAntiforgeryAsync(HttpContext, _logger))
            return BadRequest();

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

        // 锁定策略按租户设置执行（login.maxFailedAttempts / lockoutMinutes），
        // 不再依赖 Identity 全局固定的 5 次/15 分钟。
        var loginSettings = await _settingsService.GetNamespaceAsync(model.TenantId, "login");
        var maxAttempts = int.TryParse(loginSettings.GetValueOrDefault("maxFailedAttempts"), out var configuredMax) && configuredMax > 0 ? configuredMax : 5;
        var lockoutMinutes = int.TryParse(loginSettings.GetValueOrDefault("lockoutMinutes"), out var configuredMinutes) && configuredMinutes > 0 ? configuredMinutes : 15;
        if (user.LockoutEnd.HasValue && user.LockoutEnd.Value > DateTimeOffset.UtcNow)
        {
            model.ErrorMessage = _L["AuthError.AccountLocked"];
            await FillTenantInfoAsync(model);
            return View(model);
        }

        var result = await _signInManager.PasswordSignInAsync(user, model.Password, model.RememberMe, lockoutOnFailure: false);
        if (result.RequiresTwoFactor)
            return RedirectToAction(nameof(LoginWith2fa), new { returnUrl = model.ReturnUrl, rememberMe = model.RememberMe });
        if (!result.Succeeded)
        {
            _logger.LogWarning("登录失败: Code={Code}, UserName={UserName}", model.Code, model.UserName);
            user.AccessFailedCount++;
            var locked = false;
            if (user.AccessFailedCount >= maxAttempts)
            {
                user.AccessFailedCount = 0;
                user.LockoutEnd = DateTimeOffset.UtcNow.AddMinutes(lockoutMinutes);
                locked = true;
            }
            user.UpdatedAt = DateTime.UtcNow;
            await _userManager.UpdateAsync(user);
            model.ErrorMessage = locked ? _L["AuthError.AccountLocked"] : _L["AuthError.InvalidCredentials"];
            await FillTenantInfoAsync(model);
            return View(model);
        }

        if (user.AccessFailedCount != 0 || user.LockoutEnd.HasValue)
        {
            user.AccessFailedCount = 0;
            user.LockoutEnd = null;
        }
        user.LastLoginAt = DateTime.UtcNow;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);

        // 首次登录强制改密：管理员创建/重置密码的账号需先完成改密再进入后台。
        if (await IsPasswordChangeRequiredAsync(user))
            return RedirectToAction(nameof(ChangePassword), new { returnUrl = model.ReturnUrl });

        return RedirectAfterLogin(model.ReturnUrl);
    }

    /// <summary>二次验证页：输入认证器验证码或一次性恢复码。</summary>
    [HttpGet]
    public IActionResult LoginWith2fa(string? returnUrl = null, bool rememberMe = false)
        => View(new TwoFactorViewModel { ReturnUrl = returnUrl, RememberMe = rememberMe });

    /// <summary>处理二次验证并完成登录。</summary>
    [HttpPost]
    public async Task<IActionResult> LoginWith2fa(TwoFactorViewModel model)
    {
        // 与密码登录一致：兼容已登录会话下对二次验证旧页面的重复提交。
        if (!await _antiforgery.ValidateLoginAntiforgeryAsync(HttpContext, _logger))
            return BadRequest();

        var user = await _signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null)
            return RedirectToAction(nameof(Login));
        var code = (model.Code ?? string.Empty).Replace(" ", string.Empty).Trim();
        if (code.Length == 0)
        {
            model.ErrorMessage = _L["AuthError.CodeRequired"].Value;
            return View(model);
        }

        var result = await _signInManager.TwoFactorAuthenticatorSignInAsync(code, model.RememberMe, false);
        if (!result.Succeeded && !result.IsLockedOut)
        {
            // 认证器验证码失败时，再尝试一次性恢复码。
            result = await _signInManager.TwoFactorRecoveryCodeSignInAsync(code);
        }
        if (!result.Succeeded)
        {
            model.ErrorMessage = result.IsLockedOut ? _L["AuthError.AccountLocked"].Value : _L["AuthError.InvalidMfaCode"].Value;
            return View(model);
        }

        if (await IsPasswordChangeRequiredAsync(user))
            return RedirectToAction(nameof(ChangePassword), new { returnUrl = model.ReturnUrl });
        return RedirectAfterLogin(model.ReturnUrl);
    }

    /// <summary>登录成功后的统一跳转：本地 returnUrl 优先，否则回租户管理台。</summary>
    private IActionResult RedirectAfterLogin(string? returnUrl)
    {
        if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
            return LocalRedirect(returnUrl);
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
            MfaEnabled = user.TwoFactorEnabled,
            MfaConfigured = !string.IsNullOrEmpty(await _userManager.GetAuthenticatorKeyAsync(user)),
            RecoveryCodesLeft = await _userManager.CountRecoveryCodesAsync(user),
            RecoveryCodes = TempData["RecoveryCodes"] as string,
            MfaMessage = TempData["MfaMessage"] as string,
            Sessions = await _sessionService.ListAsync(user.Id),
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

    /// <summary>开始绑定认证器：生成密钥并展示 otpauth URI。</summary>
    [HttpGet]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    public async Task<IActionResult> EnableMfa()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var key = await _userManager.GetAuthenticatorKeyAsync(user);
        if (string.IsNullOrEmpty(key))
        {
            await _userManager.ResetAuthenticatorKeyAsync(user);
            key = await _userManager.GetAuthenticatorKeyAsync(user);
        }
        var account = Uri.EscapeDataString(user.UserName ?? user.Id.ToString());
        var issuer = Uri.EscapeDataString("Open IdentityServer");
        return View("MfaSetup", new MfaSetupViewModel
        {
            Secret = key ?? string.Empty,
            OtpauthUri = $"otpauth://totp/{issuer}:{account}?secret={key}&issuer={issuer}&digits=6",
            Message = TempData["MfaMessage"] as string
        });
    }

    /// <summary>校验认证器验证码并启用 MFA，返回一次性恢复码。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> EnableMfa(string? code)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var normalized = (code ?? string.Empty).Replace(" ", string.Empty).Trim();
        if (normalized.Length == 0)
        {
            TempData["MfaMessage"] = _L["Mfa.CodeRequired"].Value;
            return RedirectToAction(nameof(EnableMfa));
        }
        var valid = await _userManager.VerifyTwoFactorTokenAsync(user, _userManager.Options.Tokens.AuthenticatorTokenProvider, normalized);
        if (!valid)
        {
            TempData["MfaMessage"] = _L["Mfa.CodeInvalid"].Value;
            return RedirectToAction(nameof(EnableMfa));
        }
        user.TwoFactorEnabled = true;
        await _userManager.UpdateAsync(user);
        var codes = await _userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
        TempData["RecoveryCodes"] = string.Join("\n", codes ?? Array.Empty<string>());
        TempData["ProfileMessage"] = _L["Mfa.Enabled"].Value;
        return RedirectToAction(nameof(Profile));
    }

    /// <summary>关闭 MFA：验证码校验通过后清除认证器。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DisableMfa(string? code)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var normalized = (code ?? string.Empty).Replace(" ", string.Empty).Trim();
        var valid = await _userManager.VerifyTwoFactorTokenAsync(user, _userManager.Options.Tokens.AuthenticatorTokenProvider, normalized);
        TempData["MfaMessage"] = valid ? _L["Mfa.Disabled"].Value : _L["Mfa.CodeInvalid"].Value;
        if (valid)
        {
            await _userManager.ResetAuthenticatorKeyAsync(user);
            user.TwoFactorEnabled = false;
            await _userManager.UpdateAsync(user);
        }
        return RedirectToAction(nameof(Profile));
    }

    /// <summary>重新生成一次性恢复码（需有效认证器验证码）。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> RegenerateRecoveryCodes(string? code)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var normalized = (code ?? string.Empty).Replace(" ", string.Empty).Trim();
        var valid = await _userManager.VerifyTwoFactorTokenAsync(user, _userManager.Options.Tokens.AuthenticatorTokenProvider, normalized);
        if (!valid)
        {
            TempData["MfaMessage"] = _L["Mfa.CodeInvalid"].Value;
            return RedirectToAction(nameof(Profile));
        }
        var codes = await _userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
        TempData["RecoveryCodes"] = string.Join("\n", codes ?? Array.Empty<string>());
        TempData["MfaMessage"] = _L["Mfa.RecoveryRegenerated"].Value;
        return RedirectToAction(nameof(Profile));
    }

    /// <summary>吊销指定登录会话。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> RevokeSession(string authorizationId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        var revoked = await _sessionService.RevokeAsync(user.Id, authorizationId ?? string.Empty);
        await _logoutNotifications.NotifyBackchannelAsync(user.TenantId, user.Id);
        TempData["ProfileMessage"] = revoked ? _L["Msg.SessionRevoked"].Value : _L["Msg.SessionNotFound"].Value;
        return RedirectToAction(nameof(Profile));
    }

    /// <summary>退出所有设备：吊销全部会话并退出当前登录。</summary>
    [HttpPost]
    [Authorize(AuthenticationSchemes = "Identity.Application")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> RevokeAllSessions()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
            return Challenge();
        await _sessionService.RevokeAllAsync(user.Id);
        await _logoutNotifications.NotifyBackchannelAsync(user.TenantId, user.Id);
        await _signInManager.SignOutAsync();
        return RedirectToAction(nameof(Login));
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

    /// <summary>退出本地登录会话，并向登记的客户端发送登出通知。</summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        var user = await _userManager.GetUserAsync(User);
        IReadOnlyList<string> frontchannel = Array.Empty<string>();
        if (user is not null)
        {
            _logoutQueue.Enqueue(user.TenantId, user.Id);
            frontchannel = await _logoutNotifications.GetFrontchannelUrisAsync(user.TenantId, user.Id);
        }
        await _signInManager.SignOutAsync();
        // 改动说明：与 OIDC 登出端点一致，兼容清理旧版本可能写入租户路径下的会话 Cookie。
        IdentitySessionCookieCleaner.DeleteLegacyPathBaseCookie(HttpContext);
        if (frontchannel.Count > 0)
        {
            return View("LogoutFrontchannel", new LogoutFrontchannelViewModel
            {
                Urls = frontchannel,
                RedirectUrl = Url.Action(nameof(Login)) ?? "/Account/Login"
            });
        }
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
