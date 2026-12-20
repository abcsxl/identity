namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户资料与品牌实体：与租户一对一，保存登录页展示文案、品牌色与 Logo/Favicon 二进制资源。
/// 运行行为策略仍由 TenantSettings 管理，本实体只承载展示与资料属性。
/// </summary>
public class TenantProfile
{
    /// <summary>默认主色。</summary>
    public const string DefaultPrimaryColor = "#2563eb";

    /// <summary>默认背景色。</summary>
    public const string DefaultBackgroundColor = "#f4f6fb";

    /// <summary>默认卡片色。</summary>
    public const string DefaultSurfaceColor = "#ffffff";

    /// <summary>默认文字色。</summary>
    public const string DefaultTextColor = "#111827";

    /// <summary>默认圆角（像素）。</summary>
    public const int DefaultBorderRadius = 8;

    /// <summary>默认主题预设。</summary>
    public const string DefaultThemePreset = "default";

    /// <summary>默认登录页布局。</summary>
    public const string DefaultLoginLayout = "card";

    /// <summary>租户主键（与 Tenant 一对一，同时作为主键）。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>Logo 图片二进制数据。</summary>
    public byte[]? LogoData { get; private set; }

    /// <summary>Logo MIME 类型（由服务端按文件魔数识别后写入）。</summary>
    public string? LogoContentType { get; private set; }

    /// <summary>Favicon 图片二进制数据。</summary>
    public byte[]? FaviconData { get; private set; }

    /// <summary>Favicon MIME 类型（由服务端按文件魔数识别后写入）。</summary>
    public string? FaviconContentType { get; private set; }

    /// <summary>品牌显示名称（可选，留空时按租户展示名推导）。</summary>
    public string? BrandName { get; private set; }

    /// <summary>主色（#RRGGBB）。</summary>
    public string PrimaryColor { get; private set; } = DefaultPrimaryColor;

    /// <summary>背景色（#RRGGBB）。</summary>
    public string BackgroundColor { get; private set; } = DefaultBackgroundColor;

    /// <summary>主题预设（default/dark/minimal）。</summary>
    public string ThemePreset { get; private set; } = DefaultThemePreset;

    /// <summary>卡片/面板背景色（#RRGGBB）。</summary>
    public string SurfaceColor { get; private set; } = DefaultSurfaceColor;

    /// <summary>正文文字色（#RRGGBB）。</summary>
    public string TextColor { get; private set; } = DefaultTextColor;

    /// <summary>控件圆角（像素，0-24）。</summary>
    public int BorderRadius { get; private set; } = DefaultBorderRadius;

    /// <summary>登录页布局（card/split）。</summary>
    public string LoginLayout { get; private set; } = DefaultLoginLayout;

    /// <summary>登录页标题（可选）。</summary>
    public string? LoginTitle { get; private set; }

    /// <summary>登录页副标题（可选）。</summary>
    public string? LoginSubtitle { get; private set; }

    /// <summary>页脚文案（可选）。</summary>
    public string? FooterText { get; private set; }

    /// <summary>客服邮箱（可选）。</summary>
    public string? SupportEmail { get; private set; }

    /// <summary>客服电话（可选）。</summary>
    public string? SupportPhone { get; private set; }

    /// <summary>官网地址（可选，仅允许 http/https）。</summary>
    public string? WebsiteUrl { get; private set; }

    /// <summary>服务条款链接（可选，仅允许 http/https）。</summary>
    public string? TermsUrl { get; private set; }

    /// <summary>隐私政策链接（可选，仅允许 http/https）。</summary>
    public string? PrivacyUrl { get; private set; }

    /// <summary>最后更新时间（UTC）；资源缓存版本号也使用该值。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的无参构造函数。</summary>
    private TenantProfile() { }

    /// <summary>为指定租户创建默认资料。</summary>
    public static TenantProfile CreateDefault(Guid tenantId)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));

        return new TenantProfile
        {
            TenantId = tenantId,
            PrimaryColor = DefaultPrimaryColor,
            BackgroundColor = DefaultBackgroundColor,
            ThemePreset = DefaultThemePreset,
            SurfaceColor = DefaultSurfaceColor,
            TextColor = DefaultTextColor,
            BorderRadius = DefaultBorderRadius,
            LoginLayout = DefaultLoginLayout
        };
    }

    /// <summary>
    /// 更新租户资料与品牌配置。调用方负责完成字符串长度、颜色格式、URL 与图片资源校验。
    /// 未传新图片且未显式移除时保留原有图片；显式移除优先于新上传。
    /// </summary>
    public void Update(
        string? brandName,
        string primaryColor,
        string backgroundColor,
        string themePreset,
        string surfaceColor,
        string textColor,
        int borderRadius,
        string loginLayout,
        string? loginTitle,
        string? loginSubtitle,
        string? footerText,
        string? supportEmail,
        string? supportPhone,
        string? websiteUrl,
        string? termsUrl,
        string? privacyUrl,
        byte[]? logoData,
        string? logoContentType,
        bool removeLogo,
        byte[]? faviconData,
        string? faviconContentType,
        bool removeFavicon)
    {
        BrandName = brandName;
        PrimaryColor = primaryColor;
        BackgroundColor = backgroundColor;
        ThemePreset = themePreset;
        SurfaceColor = surfaceColor;
        TextColor = textColor;
        BorderRadius = borderRadius;
        LoginLayout = loginLayout;
        LoginTitle = loginTitle;
        LoginSubtitle = loginSubtitle;
        FooterText = footerText;
        SupportEmail = supportEmail;
        SupportPhone = supportPhone;
        WebsiteUrl = websiteUrl;
        TermsUrl = termsUrl;
        PrivacyUrl = privacyUrl;

        if (removeLogo)
        {
            LogoData = null;
            LogoContentType = null;
        }
        else if (logoData is not null)
        {
            LogoData = logoData;
            LogoContentType = logoContentType;
        }

        if (removeFavicon)
        {
            FaviconData = null;
            FaviconContentType = null;
        }
        else if (faviconData is not null)
        {
            FaviconData = faviconData;
            FaviconContentType = faviconContentType;
        }

        UpdatedAt = DateTime.UtcNow;
    }
}
