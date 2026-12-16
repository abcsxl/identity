using com.abcsxl.identity.Application.Abstractions;
using com.abcsxl.identity.Domain.Entities;
using com.abcsxl.identity.www.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;

namespace com.abcsxl.identity.www.Controllers;

/// <summary>
/// 登录页与本地会话控制器（MVC 带 View）。
/// </summary>
public class AccountController : Controller
{
    private readonly IIdentityDirectory _directory;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ILogger<AccountController> _logger;

    /// <summary>构造函数。</summary>
    public AccountController(
        IIdentityDirectory directory,
        SignInManager<ApplicationUser> signInManager,
        UserManager<ApplicationUser> userManager,
        ILogger<AccountController> logger)
    {
        _directory = directory;
        _signInManager = signInManager;
        _userManager = userManager;
        _logger = logger;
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
            model.ErrorMessage = "用户名或密码不能为空。";
            await FillTenantInfoAsync(model);
            return View(model);
        }

        var user = await _directory.FindUserByNameAsync(model.TenantId, model.UserName.Trim());
        if (user is null || !user.IsEnabled)
        {
            model.ErrorMessage = "用户名或密码错误。";
            await FillTenantInfoAsync(model);
            return View(model);
        }

        var result = await _signInManager.PasswordSignInAsync(user, model.Password, model.RememberMe, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            _logger.LogWarning("登录失败: Realm={Realm}, UserName={UserName}", model.Realm, model.UserName);
            model.ErrorMessage = result.IsLockedOut ? "账号已锁定，请稍后重试。" : "用户名或密码错误。";
            await FillTenantInfoAsync(model);
            return View(model);
        }

        user.LastLoginAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);

        if (!string.IsNullOrWhiteSpace(model.ReturnUrl) && Url.IsLocalUrl(model.ReturnUrl))
            return LocalRedirect(model.ReturnUrl);

        return RedirectToAction("Index", "Admin");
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
        return RedirectToAction(nameof(Login));
    }

    /// <summary>根据 returnUrl 中的客户端解析租户，构造登录页模型。</summary>
    private async Task<LoginViewModel> BuildLoginModelAsync(string? returnUrl)
    {
        var model = new LoginViewModel { ReturnUrl = returnUrl };
        var tenant = await ResolveTenantAsync(returnUrl);
        if (tenant is null)
        {
            model.ErrorMessage = "未找到登录入口对应的租户。";
            return model;
        }

        model.TenantId = tenant.Id;
        model.Realm = tenant.Realm;
        model.DisplayName = tenant.DisplayName;
        return model;
    }

    /// <summary>刷新模型中的租户信息。</summary>
    private async Task FillTenantInfoAsync(LoginViewModel model)
    {
        var tenant = await ResolveTenantAsync(model.ReturnUrl);
        if (tenant is not null)
        {
            model.TenantId = tenant.Id;
            model.Realm = tenant.Realm;
            model.DisplayName = tenant.DisplayName;
        }
    }

    /// <summary>解析登录请求归属租户：有 client_id 时按客户端所属租户，否则回退系统租户。</summary>
    private async Task<Tenant?> ResolveTenantAsync(string? returnUrl)
    {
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

        return await _directory.FindTenantByRealmAsync("system");
    }
}
