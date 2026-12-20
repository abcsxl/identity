using System.Net.Mail;
using System.Text.RegularExpressions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.TenantProfiles;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户资料服务实现：读取/创建默认资料、校验并保存品牌配置、读取图片资源。
/// </summary>
public class TenantProfileService : ITenantProfileService
{
    private static readonly Regex HexColorRegex = new("^#[0-9a-fA-F]{6}$", RegexOptions.Compiled);

    private readonly IdentityDbContext _dbContext;

    /// <summary>构造函数。</summary>
    public TenantProfileService(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    /// <inheritdoc />
    public async Task<TenantProfileInfo> GetAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.AsNoTracking().FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken)
            ?? throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        var profile = await _dbContext.TenantProfiles.AsNoTracking().FirstOrDefaultAsync(x => x.TenantId == tenantId, cancellationToken);
        return MapInfo(tenant, profile);
    }

    /// <inheritdoc />
    public async Task<TenantProfileInfo> EnsureExistsAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken)
            ?? throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        var profile = await _dbContext.TenantProfiles.FirstOrDefaultAsync(x => x.TenantId == tenantId, cancellationToken);
        if (profile is null)
        {
            profile = TenantProfile.CreateDefault(tenantId);
            _dbContext.TenantProfiles.Add(profile);
            await _dbContext.SaveChangesAsync(cancellationToken);
        }
        return MapInfo(tenant, profile);
    }

    /// <inheritdoc />
    public async Task<TenantProfileInfo> UpdateAsync(Guid tenantId, TenantProfileUpdateRequest request, CancellationToken cancellationToken = default)
    {
        if (request is null)
            throw new AuthOperationException("INVALID_REQUEST", "租户资料请求不能为空。");

        var tenant = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken)
            ?? throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        var profile = await _dbContext.TenantProfiles.FirstOrDefaultAsync(x => x.TenantId == tenantId, cancellationToken);
        var isNew = profile is null;
        profile ??= TenantProfile.CreateDefault(tenantId);

        var primaryColor = NormalizeColor(request.PrimaryColor, TenantProfileDefaults.PrimaryColor, "主色");
        var backgroundColor = NormalizeColor(request.BackgroundColor, TenantProfileDefaults.BackgroundColor, "背景色");
        var surfaceColor = NormalizeColor(request.SurfaceColor, TenantProfileDefaults.SurfaceColor, "卡片色");
        var textColor = NormalizeColor(request.TextColor, TenantProfileDefaults.TextColor, "文字色");
        var themePreset = NormalizeChoice(request.ThemePreset, TenantProfileDefaults.AllowedThemePresets, TenantProfileDefaults.ThemePreset, "主题预设");
        var loginLayout = NormalizeChoice(request.LoginLayout, TenantProfileDefaults.AllowedLoginLayouts, TenantProfileDefaults.LoginLayout, "登录页布局");
        var borderRadius = Math.Clamp(request.BorderRadius, 0, 24);
        var brandName = NormalizeOptionalText(request.BrandName, 100, "品牌名称");
        var loginTitle = NormalizeOptionalText(request.LoginTitle, 200, "登录页标题");
        var loginSubtitle = NormalizeOptionalText(request.LoginSubtitle, 300, "登录页副标题");
        var footerText = NormalizeOptionalText(request.FooterText, 500, "页脚文案");
        var supportPhone = NormalizeOptionalText(request.SupportPhone, 50, "客服电话");
        var supportEmail = NormalizeOptionalEmail(request.SupportEmail);
        var websiteUrl = NormalizeOptionalHttpUrl(request.WebsiteUrl, 500, "官网地址");
        var termsUrl = NormalizeOptionalHttpUrl(request.TermsUrl, 500, "服务条款链接");
        var privacyUrl = NormalizeOptionalHttpUrl(request.PrivacyUrl, 500, "隐私政策链接");

        // 上传新图片时先按魔数识别格式，校验失败直接抛出，不落库。移除标记优先于本次上传。
        string? logoContentType = null;
        if (!request.RemoveLogo && request.LogoData is { Length: > 0 })
            logoContentType = TenantBrandingAssetValidator.Validate(request.LogoData, TenantBrandingAssetKind.Logo);
        string? faviconContentType = null;
        if (!request.RemoveFavicon && request.FaviconData is { Length: > 0 })
            faviconContentType = TenantBrandingAssetValidator.Validate(request.FaviconData, TenantBrandingAssetKind.Favicon);

        profile.Update(
            brandName,
            primaryColor,
            backgroundColor,
            themePreset,
            surfaceColor,
            textColor,
            borderRadius,
            loginLayout,
            loginTitle,
            loginSubtitle,
            footerText,
            supportEmail,
            supportPhone,
            websiteUrl,
            termsUrl,
            privacyUrl,
            request.RemoveLogo ? null : request.LogoData is { Length: > 0 } ? request.LogoData : null,
            logoContentType,
            request.RemoveLogo,
            request.RemoveFavicon ? null : request.FaviconData is { Length: > 0 } ? request.FaviconData : null,
            faviconContentType,
            request.RemoveFavicon);

        if (isNew)
            _dbContext.TenantProfiles.Add(profile);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return MapInfo(tenant, profile);
    }

    /// <inheritdoc />
    public async Task<TenantBrandingAsset?> GetAssetAsync(Guid tenantId, TenantBrandingAssetKind kind, CancellationToken cancellationToken = default)
    {
        var profile = await _dbContext.TenantProfiles.AsNoTracking().FirstOrDefaultAsync(x => x.TenantId == tenantId, cancellationToken);
        if (profile is null)
            return null;

        var data = kind == TenantBrandingAssetKind.Logo ? profile.LogoData : profile.FaviconData;
        if (data is null || data.Length == 0)
            return null;
        var contentType = kind == TenantBrandingAssetKind.Logo ? profile.LogoContentType : profile.FaviconContentType;
        return new TenantBrandingAsset
        {
            Data = data,
            ContentType = string.IsNullOrWhiteSpace(contentType)
                ? (kind == TenantBrandingAssetKind.Logo ? "image/png" : "image/x-icon")
                : contentType,
            UpdatedAt = profile.UpdatedAt
        };
    }

    /// <summary>将租户与资料实体映射为查询 DTO；无资料时使用默认值。</summary>
    private static TenantProfileInfo MapInfo(Tenant tenant, TenantProfile? profile)
    {
        return new TenantProfileInfo
        {
            TenantId = tenant.Id,
            TenantCode = tenant.Code,
            TenantDisplayName = tenant.DisplayName,
            BrandName = profile?.BrandName,
            PrimaryColor = profile?.PrimaryColor ?? TenantProfile.DefaultPrimaryColor,
            BackgroundColor = profile?.BackgroundColor ?? TenantProfile.DefaultBackgroundColor,
            ThemePreset = string.IsNullOrWhiteSpace(profile?.ThemePreset) ? TenantProfile.DefaultThemePreset : profile!.ThemePreset,
            SurfaceColor = string.IsNullOrWhiteSpace(profile?.SurfaceColor) ? TenantProfile.DefaultSurfaceColor : profile!.SurfaceColor,
            TextColor = string.IsNullOrWhiteSpace(profile?.TextColor) ? TenantProfile.DefaultTextColor : profile!.TextColor,
            BorderRadius = profile?.BorderRadius ?? TenantProfile.DefaultBorderRadius,
            LoginLayout = string.IsNullOrWhiteSpace(profile?.LoginLayout) ? TenantProfile.DefaultLoginLayout : profile!.LoginLayout,
            LoginTitle = profile?.LoginTitle,
            LoginSubtitle = profile?.LoginSubtitle,
            FooterText = profile?.FooterText,
            SupportEmail = profile?.SupportEmail,
            SupportPhone = profile?.SupportPhone,
            WebsiteUrl = profile?.WebsiteUrl,
            TermsUrl = profile?.TermsUrl,
            PrivacyUrl = profile?.PrivacyUrl,
            HasLogo = profile?.LogoData is { Length: > 0 },
            HasFavicon = profile?.FaviconData is { Length: > 0 },
            UpdatedAt = profile?.UpdatedAt
        };
    }

    /// <summary>校验枚举型选项并返回小写值，非法值抛业务异常。</summary>
    private static string NormalizeChoice(string? value, IReadOnlyList<string> allowed, string fallback, string fieldName)
    {
        var normalized = (value ?? string.Empty).Trim().ToLowerInvariant();
        if (normalized.Length == 0)
            return fallback;
        if (!allowed.Contains(normalized))
            throw new AuthOperationException("INVALID_TENANT_PROFILE", $"{fieldName} 不支持：{value}。");
        return normalized;
    }

    /// <summary>校验并归一化可选文本字段，空字符串转为 null。</summary>
    private static string? NormalizeOptionalText(string? value, int maxLength, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var trimmed = value.Trim();
        if (trimmed.Length > maxLength)
            throw new AuthOperationException("INVALID_TENANT_PROFILE", $"{fieldName} 长度不能超过 {maxLength} 个字符。");
        return trimmed;
    }

    /// <summary>校验 #RRGGBB 颜色值。</summary>
    private static string NormalizeColor(string? value, string fallback, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
            return fallback;
        var trimmed = value.Trim();
        if (!HexColorRegex.IsMatch(trimmed))
            throw new AuthOperationException("INVALID_TENANT_PROFILE", $"{fieldName} 必须是 #RRGGBB 格式。");
        return trimmed.ToLowerInvariant();
    }

    /// <summary>校验可选邮箱地址。</summary>
    private static string? NormalizeOptionalEmail(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var trimmed = value.Trim();
        if (trimmed.Length > 200)
            throw new AuthOperationException("INVALID_TENANT_PROFILE", "客服邮箱长度不能超过 200 个字符。");
        if (!MailAddress.TryCreate(trimmed, out var address) || !string.Equals(address.Address, trimmed, StringComparison.OrdinalIgnoreCase))
            throw new AuthOperationException("INVALID_TENANT_PROFILE", "客服邮箱格式不正确。");
        return trimmed;
    }

    /// <summary>校验可选 http/https 绝对地址。</summary>
    private static string? NormalizeOptionalHttpUrl(string? value, int maxLength, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var trimmed = value.Trim();
        if (trimmed.Length > maxLength)
            throw new AuthOperationException("INVALID_TENANT_PROFILE", $"{fieldName} 长度不能超过 {maxLength} 个字符。");
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            throw new AuthOperationException("INVALID_TENANT_PROFILE", $"{fieldName} 必须是 http/https 绝对地址。");
        return trimmed;
    }
}
