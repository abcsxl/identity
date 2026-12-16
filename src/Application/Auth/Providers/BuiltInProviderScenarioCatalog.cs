using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// Provider 场景目录：集中声明内置平台/场景元数据，并合并部署方通过扩展点注册的额外场景。
/// </summary>
public sealed class BuiltInProviderScenarioCatalog : IProviderScenarioRegistry
{
    private readonly IReadOnlyList<ProviderScenarioMetadata> _scenarios;

    /// <summary>构造函数，合并内置场景与扩展场景元数据提供者。</summary>
    public BuiltInProviderScenarioCatalog(IEnumerable<IProviderScenarioMetadataProvider>? providers = null)
    {
        var merged = new List<ProviderScenarioMetadata>(Scenarios);
        var keys = merged.Select(x => x.ScenarioKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var provider in providers ?? Enumerable.Empty<IProviderScenarioMetadataProvider>())
        {
            foreach (var scenario in provider.GetScenarios())
            {
                if (keys.Add(scenario.ScenarioKey))
                    merged.Add(scenario);
            }
        }
        _scenarios = merged;
    }

    private static readonly IReadOnlyList<SubjectType> AllSubjects =
    [
        SubjectType.Personal,
        SubjectType.Enterprise,
        SubjectType.IndividualBusiness
    ];

    private static readonly IReadOnlyList<SubjectType> EnterpriseSubjects =
    [
        SubjectType.Enterprise,
        SubjectType.IndividualBusiness
    ];

    private static readonly IReadOnlyList<ProviderScenarioMetadata> Scenarios = BuildScenarios();

    /// <inheritdoc />
    public IReadOnlyList<ProviderScenarioMetadata> GetAll() => _scenarios;

    /// <inheritdoc />
    public ProviderScenarioMetadata? Find(string scenarioKey)
    {
        if (string.IsNullOrWhiteSpace(scenarioKey))
            return null;
        return _scenarios.FirstOrDefault(x => string.Equals(x.ScenarioKey, scenarioKey.Trim(), StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>构建内置场景元数据清单。</summary>
    private static IReadOnlyList<ProviderScenarioMetadata> BuildScenarios()
    {
        var list = new List<ProviderScenarioMetadata>
        {
            new()
            {
                ProviderKey = "wechat",
                ProviderDisplayName = "微信",
                ScenarioKey = "wechat-miniprogram",
                ScenarioDisplayName = "微信小程序",
                Description = "小程序 wx.login 静默登录（jscode2session 换取 openid/unionid）。",
                IsAvailable = true,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true, Placeholder = "wx..." },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true, Placeholder = "微信小程序 AppSecret" }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "silent-login", DisplayName = "静默登录", Description = "wx.login code 换取 openid", SupportedSubjectTypes = AllSubjects },
                    new ProviderCapabilityMetadata { Key = "phone-number", DisplayName = "手机号快速验证", Description = "需企业主体并完成微信认证", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "wechat",
                ProviderDisplayName = "微信",
                ScenarioKey = "wechat-app",
                ScenarioDisplayName = "微信 App",
                Description = "开放平台移动应用 OpenSDK 授权登录（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "universalLink", DisplayName = "Universal Link", IsRequired = false }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "app-login", DisplayName = "App 授权登录", Description = "需开放平台移动应用及开发者资质认证", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "wechat",
                ProviderDisplayName = "微信",
                ScenarioKey = "wechat-mp",
                ScenarioDisplayName = "微信 H5（公众号）",
                Description = "已认证服务号网页授权（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "redirectUri", DisplayName = "回调地址", IsRequired = false }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "h5-login", DisplayName = "公众号网页登录", Description = "需已认证服务号", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "wechat",
                ProviderDisplayName = "微信",
                ScenarioKey = "wechat-web",
                ScenarioDisplayName = "微信网站扫码",
                Description = "开放平台网站应用扫码登录（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "redirectUri", DisplayName = "回调地址", IsRequired = false }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "web-login", DisplayName = "网站扫码登录", Description = "需开放平台网站应用", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "douyin",
                ProviderDisplayName = "抖音",
                ScenarioKey = "douyin-miniprogram",
                ScenarioDisplayName = "抖音小程序",
                Description = "小程序 tt.login 静默登录（v2/jscode2session 换取 openid/unionid）。",
                IsAvailable = true,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "silent-login", DisplayName = "静默登录", Description = "tt.login code 换取 openid", SupportedSubjectTypes = AllSubjects },
                    new ProviderCapabilityMetadata { Key = "phone-number", DisplayName = "手机号授权", Description = "以平台当期主体规则为准", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "douyin",
                ProviderDisplayName = "抖音",
                ScenarioKey = "douyin-app",
                ScenarioDisplayName = "抖音 App",
                Description = "抖音开放平台 App 授权登录（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "app-login", DisplayName = "App 授权登录", Description = "以平台当期规则为准", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "douyin",
                ProviderDisplayName = "抖音",
                ScenarioKey = "douyin-h5",
                ScenarioDisplayName = "抖音 H5",
                Description = "抖音开放平台 H5 授权登录（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appSecret", DisplayName = "AppSecret", IsSecret = true, IsRequired = true }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "h5-login", DisplayName = "H5 授权登录", Description = "以平台当期规则为准", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "alipay",
                ProviderDisplayName = "支付宝",
                ScenarioKey = "alipay-miniprogram",
                ScenarioDisplayName = "支付宝小程序",
                Description = "小程序 my.getAuthCode 静默登录（alipay.system.oauth.token 换取身份）。",
                IsAvailable = true,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appPrivateKey", DisplayName = "应用私钥", IsSecret = true, IsRequired = true, Placeholder = "PKCS8/PKCS1 PEM 或 Base64" },
                    new ProviderConfigFieldMetadata { Key = "alipayPublicKey", DisplayName = "支付宝公钥", IsRequired = false }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "silent-login", DisplayName = "静默登录", Description = "my.getAuthCode 换取 openid", SupportedSubjectTypes = AllSubjects },
                    new ProviderCapabilityMetadata { Key = "phone-number", DisplayName = "手机号授权", Description = "以平台当期主体规则为准", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "alipay",
                ProviderDisplayName = "支付宝",
                ScenarioKey = "alipay-app",
                ScenarioDisplayName = "支付宝 App",
                Description = "支付宝 App 授权登录（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appPrivateKey", DisplayName = "应用私钥", IsSecret = true, IsRequired = true }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "app-login", DisplayName = "App 授权登录", Description = "以平台当期规则为准", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "alipay",
                ProviderDisplayName = "支付宝",
                ScenarioKey = "alipay-h5",
                ScenarioDisplayName = "支付宝 H5",
                Description = "支付宝 H5 授权登录（后续扩展）。",
                IsAvailable = false,
                ConfigFields =
                [
                    new ProviderConfigFieldMetadata { Key = "appId", DisplayName = "AppID", IsRequired = true },
                    new ProviderConfigFieldMetadata { Key = "appPrivateKey", DisplayName = "应用私钥", IsSecret = true, IsRequired = true }
                ],
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "h5-login", DisplayName = "H5 授权登录", Description = "以平台当期规则为准", SupportedSubjectTypes = EnterpriseSubjects }
                ]
            },
            new()
            {
                ProviderKey = "phone",
                ProviderDisplayName = "手机号",
                ScenarioKey = "sms-code",
                ScenarioDisplayName = "手机号验证码",
                Description = "手机号 + 短信验证码登录/注册；短信通道由部署配置或租户通道配置决定。",
                IsAvailable = true,
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "sms-login", DisplayName = "验证码登录", Description = "所有主体可用", SupportedSubjectTypes = AllSubjects }
                ]
            },
            new()
            {
                ProviderKey = "phone",
                ProviderDisplayName = "手机号",
                ScenarioKey = "phone-password",
                ScenarioDisplayName = "手机号密码",
                Description = "手机号 + 密码登录。",
                IsAvailable = true,
                Capabilities =
                [
                    new ProviderCapabilityMetadata { Key = "password-login", DisplayName = "密码登录", Description = "所有主体可用", SupportedSubjectTypes = AllSubjects }
                ]
            }
        };

        return list;
    }
}
