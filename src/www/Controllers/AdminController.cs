using com.abcsxl.identity.Application.Abstractions;
using com.abcsxl.identity.Domain.Entities;
using com.abcsxl.identity.www.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace com.abcsxl.identity.www.Controllers;

/// <summary>
/// 管理后台页面控制器（MVC 带 View），当前提供登录后首页与租户列表展示。
/// </summary>
[Authorize(AuthenticationSchemes = "Identity.Application")]
public class AdminController : Controller
{
    private readonly IIdentityDirectory _directory;
    private readonly UserManager<ApplicationUser> _userManager;

    /// <summary>构造函数。</summary>
    public AdminController(IIdentityDirectory directory, UserManager<ApplicationUser> userManager)
    {
        _directory = directory;
        _userManager = userManager;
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
}
