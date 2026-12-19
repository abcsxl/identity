using System.Globalization;
using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.WebUtilities;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 登录页与后台布局使用的租户品牌视图模型。
/// </summary>
public class TenantBrandingViewModel
{
    /// <summary>租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>租户 Code。</summary>
    public string TenantCode { get; set; } = "system";

    /// <summary>品牌名称（用于标题与顶栏）。</summary>
    public string BrandName { get; set; } = TenantProfileDefaults.PlatformBrandName;

    /// <summary>主色（#RRGGBB）。</summary>
    public string PrimaryColor { get; set; } = TenantProfileDefaults.PrimaryColor;

    /// <summary>主色悬停态（#RRGGBB）。</summary>
    public string PrimaryHoverColor { get; set; } = TenantProfileDefaults.PrimaryColor;

    /// <summary>背景色（#RRGGBB）。</summary>
    public string BackgroundColor { get; set; } = TenantProfileDefaults.BackgroundColor;

    /// <summary>卡片/面板背景色（#RRGGBB）。</summary>
    public string SurfaceColor { get; set; } = TenantProfileDefaults.SurfaceColor;

    /// <summary>正文文字色（#RRGGBB）。</summary>
    public string TextColor { get; set; } = TenantProfileDefaults.TextColor;

    /// <summary>控件圆角（像素）。</summary>
    public int BorderRadius { get; set; } = TenantProfileDefaults.BorderRadius;

    /// <summary>登录页布局（card/split）。</summary>
    public string LoginLayout { get; set; } = TenantProfileDefaults.LoginLayout;

    /// <summary>主题预设。</summary>
    public string ThemePreset { get; set; } = TenantProfileDefaults.ThemePreset;

    /// <summary>登录页标题（空表示由界面按语言生成默认标题）。</summary>
    public string LoginTitle { get; set; } = string.Empty;

    /// <summary>登录页副标题（空表示由界面按语言生成默认副标题）。</summary>
    public string LoginSubtitle { get; set; } = string.Empty;

    /// <summary>页脚文案。</summary>
    public string? FooterText { get; set; }

    /// <summary>客服邮箱。</summary>
    public string? SupportEmail { get; set; }

    /// <summary>客服电话。</summary>
    public string? SupportPhone { get; set; }

    /// <summary>官网地址。</summary>
    public string? WebsiteUrl { get; set; }

    /// <summary>服务条款链接。</summary>
    public string? TermsUrl { get; set; }

    /// <summary>隐私政策链接。</summary>
    public string? PrivacyUrl { get; set; }

    /// <summary>Logo 地址（无 Logo 时为 null）。</summary>
    public string? LogoUrl { get; set; }

    /// <summary>Favicon 地址（无 Favicon 时为 null）。</summary>
    public string? FaviconUrl { get; set; }

    /// <summary>是否展示 Logo。</summary>
    public bool HasLogo => !string.IsNullOrWhiteSpace(LogoUrl);

    /// <summary>是否有页脚内容（文案、联系方式或协议链接任一存在）。</summary>
    public bool HasFooter => !string.IsNullOrWhiteSpace(FooterText)
        || !string.IsNullOrWhiteSpace(SupportEmail)
        || !string.IsNullOrWhiteSpace(SupportPhone)
        || !string.IsNullOrWhiteSpace(WebsiteUrl)
        || !string.IsNullOrWhiteSpace(TermsUrl)
        || !string.IsNullOrWhiteSpace(PrivacyUrl);

    /// <summary>平台默认品牌（数据库尚无租户或系统租户资料时兜底）。</summary>
    public static TenantBrandingViewModel Default(string tenantCode = "system", string? displayName = null)
    {
        var brandName = string.Equals(tenantCode, "system", StringComparison.OrdinalIgnoreCase)
            ? TenantProfileDefaults.PlatformBrandName
            : (string.IsNullOrWhiteSpace(displayName) ? tenantCode : displayName);
        return new TenantBrandingViewModel
        {
            TenantCode = tenantCode,
            BrandName = brandName,
            PrimaryColor = TenantProfileDefaults.PrimaryColor,
            PrimaryHoverColor = Darken(TenantProfileDefaults.PrimaryColor),
            BackgroundColor = TenantProfileDefaults.BackgroundColor
        };
    }

    /// <summary>由租户与租户资料构造品牌视图模型，并按规则计算默认文案与资源地址。</summary>
    public static TenantBrandingViewModel From(Tenant tenant, TenantProfileInfo profile)
    {
        var isSystem = string.Equals(tenant.Code, "system", StringComparison.OrdinalIgnoreCase);
        var brandName = !string.IsNullOrWhiteSpace(profile.BrandName)
            ? profile.BrandName.Trim()
            : (isSystem ? TenantProfileDefaults.PlatformBrandName : tenant.DisplayName);
        var loginTitle = profile.LoginTitle?.Trim() ?? string.Empty;
        var loginSubtitle = profile.LoginSubtitle?.Trim() ?? string.Empty;
        var version = profile.UpdatedAt?.Ticks ?? 0L;
        var code = Uri.EscapeDataString(tenant.Code);
        var primary = string.IsNullOrWhiteSpace(profile.PrimaryColor) ? TenantProfileDefaults.PrimaryColor : profile.PrimaryColor;
        var background = string.IsNullOrWhiteSpace(profile.BackgroundColor) ? TenantProfileDefaults.BackgroundColor : profile.BackgroundColor;

        return new TenantBrandingViewModel
        {
            TenantId = tenant.Id,
            TenantCode = tenant.Code,
            BrandName = brandName,
            PrimaryColor = primary,
            PrimaryHoverColor = Darken(primary),
            BackgroundColor = background,
            SurfaceColor = string.IsNullOrWhiteSpace(profile.SurfaceColor) ? TenantProfileDefaults.SurfaceColor : profile.SurfaceColor,
            TextColor = string.IsNullOrWhiteSpace(profile.TextColor) ? TenantProfileDefaults.TextColor : profile.TextColor,
            BorderRadius = profile.BorderRadius,
            LoginLayout = string.IsNullOrWhiteSpace(profile.LoginLayout) ? TenantProfileDefaults.LoginLayout : profile.LoginLayout,
            ThemePreset = string.IsNullOrWhiteSpace(profile.ThemePreset) ? TenantProfileDefaults.ThemePreset : profile.ThemePreset,
            LoginTitle = loginTitle,
            LoginSubtitle = loginSubtitle,
            FooterText = profile.FooterText,
            SupportEmail = profile.SupportEmail,
            SupportPhone = profile.SupportPhone,
            WebsiteUrl = profile.WebsiteUrl,
            TermsUrl = profile.TermsUrl,
            PrivacyUrl = profile.PrivacyUrl,
            LogoUrl = profile.HasLogo ? $"/tenants/{code}/branding/logo?v={version}" : null,
            FaviconUrl = profile.HasFavicon ? $"/tenants/{code}/branding/favicon?v={version}" : null
        };
    }

    /// <summary>将 #RRGGBB 颜色按比例压暗，用于按钮悬停态；格式异常时返回原色。</summary>
    private static string Darken(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex) || hex.Length != 7 || hex[0] != '#')
            return hex;
        try
        {
            var r = int.Parse(hex.AsSpan(1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            var g = int.Parse(hex.AsSpan(3, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            var b = int.Parse(hex.AsSpan(5, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            r = (int)Math.Round(r * 0.85);
            g = (int)Math.Round(g * 0.85);
            b = (int)Math.Round(b * 0.85);
            return $"#{r:x2}{g:x2}{b:x2}";
        }
        catch (FormatException)
        {
            return hex;
        }
    }
}

/// <summary>
/// 租户品牌解析器：按请求路径租户、登录用户所属租户、returnUrl 客户端所属租户依次解析并加载品牌资料。
/// </summary>
public interface ITenantBrandingResolver
{
    /// <summary>按当前请求上下文解析品牌。</summary>
    Task<TenantBrandingViewModel> ResolveAsync(HttpContext context, CancellationToken cancellationToken = default);

    /// <summary>按已知租户解析品牌。</summary>
    Task<TenantBrandingViewModel> ResolveForTenantAsync(Tenant tenant, CancellationToken cancellationToken = default);
}

/// <summary>
/// 租户品牌解析器实现。
/// </summary>
public sealed class TenantBrandingResolver : ITenantBrandingResolver
{
    private readonly IIdentityDirectory _directory;
    private readonly ITenantProfileService _profileService;

    /// <summary>构造函数。</summary>
    public TenantBrandingResolver(IIdentityDirectory directory, ITenantProfileService profileService)
    {
        _directory = directory;
        _profileService = profileService;
    }

    /// <inheritdoc />
    public async Task<TenantBrandingViewModel> ResolveAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        Tenant? tenant = null;
        if (context.Items.TryGetValue("IdentityTenantId", out var tenantIdRaw) && tenantIdRaw is Guid tenantId && tenantId != Guid.Empty)
        {
            var tenants = await _directory.GetTenantsAsync(cancellationToken);
            tenant = tenants.FirstOrDefault(x => x.Id == tenantId);
        }
        else if (context.Items.TryGetValue("IdentityTenantCode", out var tenantCodeRaw) && tenantCodeRaw is string tenantCode && !string.IsNullOrWhiteSpace(tenantCode))
        {
            tenant = await _directory.FindTenantByCodeAsync(tenantCode, cancellationToken);
        }

        if (tenant is null && context.User.Identity?.IsAuthenticated == true)
        {
            var userIdText = context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? context.User.FindFirstValue("sub");
            if (Guid.TryParse(userIdText, out var userId))
            {
                var user = await _directory.FindUserByIdAsync(userId, cancellationToken);
                if (user is not null)
                {
                    var tenants = await _directory.GetTenantsAsync(cancellationToken);
                    tenant = tenants.FirstOrDefault(x => x.Id == user.TenantId);
                }
            }
        }

        if (tenant is null)
        {
            var returnUrl = context.Request.Query["returnUrl"].FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(returnUrl))
            {
                var queryIndex = returnUrl.IndexOf('?');
                if (queryIndex >= 0)
                {
                    var query = QueryHelpers.ParseQuery(returnUrl[queryIndex..]);
                    if (query.TryGetValue("client_id", out var clientIdValue))
                    {
                        var clientId = clientIdValue.ToString();
                        var resolvedTenantId = await _directory.FindTenantIdByClientIdAsync(clientId, cancellationToken);
                        if (resolvedTenantId.HasValue)
                        {
                            var tenants = await _directory.GetTenantsAsync(cancellationToken);
                            tenant = tenants.FirstOrDefault(x => x.Id == resolvedTenantId.Value);
                        }
                    }
                }
            }
        }

        if (tenant is null)
            tenant = await _directory.FindTenantByCodeAsync("system", cancellationToken);

        if (tenant is null)
            return TenantBrandingViewModel.Default();

        return await ResolveForTenantAsync(tenant, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<TenantBrandingViewModel> ResolveForTenantAsync(Tenant tenant, CancellationToken cancellationToken = default)
    {
        var profile = await _profileService.GetAsync(tenant.Id, cancellationToken);
        return TenantBrandingViewModel.From(tenant, profile);
    }
}

/// <summary>
/// MVC 全局品牌过滤器：动作执行前解析当前请求品牌并写入 HttpContext.Items，供布局与页面统一读取。
/// </summary>
public sealed class TenantBrandingFilter : IAsyncActionFilter
{
    /// <inheritdoc />
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var resolver = context.HttpContext.RequestServices.GetRequiredService<ITenantBrandingResolver>();
        context.HttpContext.Items["TenantBranding"] = await resolver.ResolveAsync(context.HttpContext);
        await next();
    }
}
