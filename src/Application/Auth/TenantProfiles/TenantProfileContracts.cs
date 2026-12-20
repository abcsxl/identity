namespace abcsxl.identity.Application.Auth.TenantProfiles;

/// <summary>
/// 租户品牌图片资源类型。
/// </summary>
public enum TenantBrandingAssetKind
{
    /// <summary>登录页/后台 Logo。</summary>
    Logo = 1,

    /// <summary>浏览器 Favicon。</summary>
    Favicon = 2
}

/// <summary>
/// 租户资料查询结果（不包含图片二进制内容）。
/// </summary>
public class TenantProfileInfo
{
    /// <summary>租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;

    /// <summary>租户展示名称。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;

    /// <summary>品牌显示名称（可选）。</summary>
    public string? BrandName { get; set; }

    /// <summary>主色（#RRGGBB）。</summary>
    public string PrimaryColor { get; set; } = string.Empty;

    /// <summary>背景色（#RRGGBB）。</summary>
    public string BackgroundColor { get; set; } = string.Empty;

    /// <summary>主题预设（default/dark/minimal）。</summary>
    public string ThemePreset { get; set; } = "default";

    /// <summary>卡片/面板背景色（#RRGGBB）。</summary>
    public string SurfaceColor { get; set; } = "#ffffff";

    /// <summary>正文文字色（#RRGGBB）。</summary>
    public string TextColor { get; set; } = "#111827";

    /// <summary>控件圆角（像素）。</summary>
    public int BorderRadius { get; set; } = 8;

    /// <summary>登录页布局（card/split）。</summary>
    public string LoginLayout { get; set; } = "card";

    /// <summary>登录页标题（可选）。</summary>
    public string? LoginTitle { get; set; }

    /// <summary>登录页副标题（可选）。</summary>
    public string? LoginSubtitle { get; set; }

    /// <summary>页脚文案（可选）。</summary>
    public string? FooterText { get; set; }

    /// <summary>客服邮箱（可选）。</summary>
    public string? SupportEmail { get; set; }

    /// <summary>客服电话（可选）。</summary>
    public string? SupportPhone { get; set; }

    /// <summary>官网地址（可选）。</summary>
    public string? WebsiteUrl { get; set; }

    /// <summary>服务条款链接（可选）。</summary>
    public string? TermsUrl { get; set; }

    /// <summary>隐私政策链接（可选）。</summary>
    public string? PrivacyUrl { get; set; }

    /// <summary>是否已有 Logo。</summary>
    public bool HasLogo { get; set; }

    /// <summary>是否已有 Favicon。</summary>
    public bool HasFavicon { get; set; }

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; set; }
}

/// <summary>
/// 租户资料更新请求；图片字段为空且未设置移除标记时保留原图片。
/// </summary>
public class TenantProfileUpdateRequest
{
    /// <summary>品牌显示名称。</summary>
    public string? BrandName { get; set; }

    /// <summary>主色（#RRGGBB）。</summary>
    public string PrimaryColor { get; set; } = TenantProfileDefaults.PrimaryColor;

    /// <summary>背景色（#RRGGBB）。</summary>
    public string BackgroundColor { get; set; } = TenantProfileDefaults.BackgroundColor;

    /// <summary>主题预设（default/dark/minimal）。</summary>
    public string ThemePreset { get; set; } = TenantProfileDefaults.ThemePreset;

    /// <summary>卡片/面板背景色（#RRGGBB）。</summary>
    public string SurfaceColor { get; set; } = TenantProfileDefaults.SurfaceColor;

    /// <summary>正文文字色（#RRGGBB）。</summary>
    public string TextColor { get; set; } = TenantProfileDefaults.TextColor;

    /// <summary>控件圆角（像素，0-24）。</summary>
    public int BorderRadius { get; set; } = TenantProfileDefaults.BorderRadius;

    /// <summary>登录页布局（card/split）。</summary>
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

    /// <summary>新 Logo 二进制数据（可选）。</summary>
    public byte[]? LogoData { get; set; }

    /// <summary>是否移除现有 Logo。</summary>
    public bool RemoveLogo { get; set; }

    /// <summary>新 Favicon 二进制数据（可选）。</summary>
    public byte[]? FaviconData { get; set; }

    /// <summary>是否移除现有 Favicon。</summary>
    public bool RemoveFavicon { get; set; }
}

/// <summary>
/// 租户品牌图片资源读取结果。
/// </summary>
public class TenantBrandingAsset
{
    /// <summary>图片二进制数据。</summary>
    public byte[] Data { get; set; } = Array.Empty<byte>();

    /// <summary>图片 MIME 类型。</summary>
    public string ContentType { get; set; } = "application/octet-stream";

    /// <summary>资源版本时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; set; }
}

/// <summary>
/// 租户资料服务：读取、创建默认资料、更新品牌配置与读取图片资源。
/// </summary>
public interface ITenantProfileService
{
    /// <summary>读取租户资料；尚无记录时返回默认值（不修改数据库）。</summary>
    Task<TenantProfileInfo> GetAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>确保租户资料记录存在，不存在则创建默认记录。</summary>
    Task<TenantProfileInfo> EnsureExistsAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>校验并保存租户资料与品牌配置。</summary>
    Task<TenantProfileInfo> UpdateAsync(Guid tenantId, TenantProfileUpdateRequest request, CancellationToken cancellationToken = default);

    /// <summary>按类型读取租户品牌图片；不存在返回 null。</summary>
    Task<TenantBrandingAsset?> GetAssetAsync(Guid tenantId, TenantBrandingAssetKind kind, CancellationToken cancellationToken = default);
}

/// <summary>
/// 租户资料默认值与资源限制常量。
/// </summary>
public static class TenantProfileDefaults
{
    /// <summary>默认主色。</summary>
    public const string PrimaryColor = "#2563eb";

    /// <summary>默认背景色。</summary>
    public const string BackgroundColor = "#f4f6fb";

    /// <summary>默认卡片色。</summary>
    public const string SurfaceColor = "#ffffff";

    /// <summary>默认文字色。</summary>
    public const string TextColor = "#111827";

    /// <summary>默认圆角（像素）。</summary>
    public const int BorderRadius = 8;

    /// <summary>默认主题预设。</summary>
    public const string ThemePreset = "default";

    /// <summary>默认登录页布局。</summary>
    public const string LoginLayout = "card";

    /// <summary>允许的主题预设。</summary>
    public static readonly IReadOnlyList<string> AllowedThemePresets = new[] { "default", "dark", "minimal" };

    /// <summary>允许的登录页布局。</summary>
    public static readonly IReadOnlyList<string> AllowedLoginLayouts = new[] { "card", "split" };

    /// <summary>Logo 最大字节数（512 KiB）。</summary>
    public const int MaxLogoBytes = 512 * 1024;

    /// <summary>Favicon 最大字节数（128 KiB）。</summary>
    public const int MaxFaviconBytes = 128 * 1024;

    /// <summary>系统租户默认品牌名。</summary>
    public const string PlatformBrandName = "Open IdentityServer";
}

/// <summary>
/// 品牌图片资源校验器：只接受常见位图格式，按魔数识别真实 MIME，拒绝 SVG/HTML 等可脚本化内容。
/// </summary>
public static class TenantBrandingAssetValidator
{
    /// <summary>
    /// 校验图片字节并返回规范化 MIME 类型；格式不支持、超过大小限制或为空时抛出 AuthOperationException。
    /// </summary>
    public static string Validate(byte[]? data, TenantBrandingAssetKind kind)
    {
        var maxBytes = kind == TenantBrandingAssetKind.Logo ? TenantProfileDefaults.MaxLogoBytes : TenantProfileDefaults.MaxFaviconBytes;
        var label = kind == TenantBrandingAssetKind.Logo ? "Logo" : "Favicon";
        if (data is null || data.Length == 0)
            throw new AuthOperationException("INVALID_BRANDING_ASSET", $"{label} 文件不能为空。");
        if (data.Length > maxBytes)
            throw new AuthOperationException("BRANDING_ASSET_TOO_LARGE", $"{label} 文件不能超过 {maxBytes / 1024} KB。");

        if (data.Length >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47
            && data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A)
            return "image/png";

        if (data.Length >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
            return "image/jpeg";

        if (data.Length >= 12 && data[0] == 0x52 && data[1] == 0x49 && data[2] == 0x46 && data[3] == 0x46
            && data[8] == 0x57 && data[9] == 0x45 && data[10] == 0x42 && data[11] == 0x50)
            return "image/webp";

        if (data.Length >= 4 && data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x01 && data[3] == 0x00)
            return "image/x-icon";

        throw new AuthOperationException("UNSUPPORTED_BRANDING_ASSET", $"{label} 仅支持 PNG、JPEG、WebP、ICO 格式。");
    }
}
