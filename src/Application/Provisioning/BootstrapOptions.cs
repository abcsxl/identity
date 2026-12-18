namespace abcsxl.identity.Application.Provisioning;

/// <summary>
/// 启动引导配置：仅在配置中声明、由部署方提供的租户/客户端/用户初始化数据，不包含任何内置租户。
/// </summary>
public class BootstrapOptions
{
    /// <summary>配置节名称。</summary>
    public const string SectionName = "Bootstrap";

    /// <summary>系统租户与平台管理员引导配置。</summary>
    public BootstrapSystemAdminOptions SystemAdmin { get; set; } = new();

    /// <summary>需要引导创建的普通租户列表。</summary>
    public List<BootstrapTenantOptions> Tenants { get; set; } = new();
}

/// <summary>系统租户与平台管理员引导配置。</summary>
public class BootstrapSystemAdminOptions
{
    /// <summary>系统租户标识（Code）。</summary>
    public string Code { get; set; } = "system";

    /// <summary>系统租户展示名称。</summary>
    public string DisplayName { get; set; } = "Identity";

    /// <summary>平台管理员用户名，留空则跳过创建。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>平台管理员初始密码，留空则跳过创建。</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>平台管理员邮箱。</summary>
    public string? Email { get; set; }

    /// <summary>系统租户初始品牌资料（可选，仅首次创建租户时写入，不覆盖后续管理端修改）。</summary>
    public BootstrapTenantProfileOptions? Profile { get; set; }
}

/// <summary>单个租户的引导配置。</summary>
public class BootstrapTenantOptions
{
    /// <summary>租户标识（Code）。</summary>
    public string Code { get; set; } = string.Empty;

    /// <summary>租户展示名称。</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>租户描述。</summary>
    public string? Description { get; set; }

    /// <summary>引导创建的用户。</summary>
    public List<BootstrapUserOptions> Users { get; set; } = new();

    /// <summary>引导创建的 OIDC 客户端。</summary>
    public List<BootstrapClientOptions> Clients { get; set; } = new();

    /// <summary>引导创建的租户 Scope（名称 -> 受众列表）。</summary>
    public List<BootstrapScopeOptions> Scopes { get; set; } = new();

    /// <summary>租户初始品牌资料（可选，仅首次创建租户时写入，不覆盖后续管理端修改）。</summary>
    public BootstrapTenantProfileOptions? Profile { get; set; }
}

/// <summary>
/// 引导租户品牌资料配置，字段与 TenantProfile 对应；图片使用 Base64（不支持 data URL 前缀）。
/// </summary>
public class BootstrapTenantProfileOptions
{
    /// <summary>品牌显示名称。</summary>
    public string? BrandName { get; set; }

    /// <summary>主色（#RRGGBB）。</summary>
    public string? PrimaryColor { get; set; }

    /// <summary>背景色（#RRGGBB）。</summary>
    public string? BackgroundColor { get; set; }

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

    /// <summary>Logo 图片 Base64（PNG/JPEG/WebP/ICO）。</summary>
    public string? LogoBase64 { get; set; }

    /// <summary>Favicon 图片 Base64（PNG/JPEG/WebP/ICO）。</summary>
    public string? FaviconBase64 { get; set; }
}

/// <summary>引导租户 Scope 配置。</summary>
public class BootstrapScopeOptions
{
    /// <summary>Scope 名称。</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }

    /// <summary>描述。</summary>
    public string? Description { get; set; }

    /// <summary>受众（Audience）列表。</summary>
    public List<string> Audiences { get; set; } = new();

    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; set; } = true;
}

/// <summary>引导用户配置。</summary>
public class BootstrapUserOptions
{
    /// <summary>用户名。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>初始密码。</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }

    /// <summary>邮箱。</summary>
    public string? Email { get; set; }

    /// <summary>手机号。</summary>
    public string? PhoneNumber { get; set; }

    /// <summary>可选角色名（platform_admin / tenant_admin）。</summary>
    public string? Role { get; set; }

    /// <summary>是否标记为后台账号。</summary>
    public bool IsBackendAccount { get; set; }

    /// <summary>是否强制首次登录修改密码。</summary>
    public bool MustChangePassword { get; set; }
}

/// <summary>引导 OIDC 客户端配置。</summary>
public class BootstrapClientOptions
{
    /// <summary>客户端标识。</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>客户端展示名称。</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>客户端密钥；留空表示公共客户端（PKCE）。</summary>
    public string? ClientSecret { get; set; }

    /// <summary>允许的回调地址。</summary>
    public List<string> RedirectUris { get; set; } = new();

    /// <summary>允许的登出后回调地址。</summary>
    public List<string> PostLogoutRedirectUris { get; set; } = new();

    /// <summary>允许请求的 scope 列表。</summary>
    public List<string> Scopes { get; set; } = new();

    /// <summary>允许的授权类型；留空默认为 authorization_code + refresh_token。</summary>
    public List<string>? AllowedGrantTypes { get; set; }

    /// <summary>客户端渠道：public/admin/service，默认 public。</summary>
    public string Channel { get; set; } = "public";

    /// <summary>是否允许后台账号登录；留空按渠道默认（Public=false、Admin=true、Service=false）。</summary>
    public bool? AllowBackendAccounts { get; set; }
}
