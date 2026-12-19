using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Http;

namespace abcsxl.identity.www.Models;

/// <summary>
/// 租户资料（品牌）管理页模型。
/// </summary>
public class AdminProfileViewModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;

    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;

    /// <summary>是否平台管理员（可切换目标租户）。</summary>
    public bool IsPlatformAdmin { get; set; }

    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();

    /// <summary>当前租户资料。</summary>
    public TenantProfileInfo Profile { get; set; } = new();

    /// <summary>成功提示。</summary>
    public string? Message { get; set; }

    /// <summary>错误提示。</summary>
    public string? ErrorMessage { get; set; }
}

/// <summary>
/// 租户资料保存表单模型。
/// </summary>
public class ProfileFormModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>品牌名称。</summary>
    public string? BrandName { get; set; }

    /// <summary>主色。</summary>
    public string PrimaryColor { get; set; } = TenantProfileDefaults.PrimaryColor;

    /// <summary>背景色。</summary>
    public string BackgroundColor { get; set; } = TenantProfileDefaults.BackgroundColor;

    /// <summary>主题预设。</summary>
    public string ThemePreset { get; set; } = TenantProfileDefaults.ThemePreset;

    /// <summary>卡片色。</summary>
    public string SurfaceColor { get; set; } = TenantProfileDefaults.SurfaceColor;

    /// <summary>文字色。</summary>
    public string TextColor { get; set; } = TenantProfileDefaults.TextColor;

    /// <summary>控件圆角（像素）。</summary>
    public int BorderRadius { get; set; } = TenantProfileDefaults.BorderRadius;

    /// <summary>登录页布局。</summary>
    public string LoginLayout { get; set; } = TenantProfileDefaults.LoginLayout;

    /// <summary>登录页标题。</summary>
    public string? LoginTitle { get; set; }

    /// <summary>登录页副标题。</summary>
    public string? LoginSubtitle { get; set; }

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

    /// <summary>上传的 Logo 文件。</summary>
    public IFormFile? LogoFile { get; set; }

    /// <summary>上传的 Favicon 文件。</summary>
    public IFormFile? FaviconFile { get; set; }

    /// <summary>是否移除现有 Logo。</summary>
    public bool RemoveLogo { get; set; }

    /// <summary>是否移除现有 Favicon。</summary>
    public bool RemoveFavicon { get; set; }
}
