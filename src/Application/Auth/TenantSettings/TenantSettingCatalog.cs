namespace abcsxl.identity.Application.Auth.TenantSettings;

/// <summary>
/// 租户配置值类型。
/// </summary>
public enum TenantSettingValueType
{
    /// <summary>整数。</summary>
    Int = 1,

    /// <summary>布尔值。</summary>
    Bool = 2,

    /// <summary>字符串列表（逗号分隔保存）。</summary>
    StringList = 3,

    /// <summary>普通字符串。</summary>
    String = 4
}

/// <summary>
/// 租户配置项定义：命名空间、键、类型、默认值与硬边界。
/// </summary>
public sealed class TenantSettingDefinition
{
    /// <summary>命名空间。</summary>
    public required string Namespace { get; init; }

    /// <summary>配置键。</summary>
    public required string Key { get; init; }

    /// <summary>展示名称。</summary>
    public required string DisplayName { get; init; }

    /// <summary>说明。</summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>值类型。</summary>
    public required TenantSettingValueType ValueType { get; init; }

    /// <summary>默认值字符串。</summary>
    public required string DefaultValue { get; init; }

    /// <summary>整数最小值。</summary>
    public int? MinValue { get; init; }

    /// <summary>整数最大值。</summary>
    public int? MaxValue { get; init; }

    /// <summary>字符串列表可选值（为空表示不限制）。</summary>
    public IReadOnlyList<string>? AllowedValues { get; init; }

    /// <summary>字符串最大长度（仅 String 类型有效）。</summary>
    public int? MaxLength { get; init; }

    /// <summary>界面展示名称的资源键（按命名空间与键约定）。</summary>
    public string DisplayNameKey => $"TenantSetting.{Namespace}.{Key}.Name";

    /// <summary>界面说明的资源键（按命名空间与键约定）。</summary>
    public string DescriptionKey => $"TenantSetting.{Namespace}.{Key}.Description";
}

/// <summary>
/// 内置租户配置目录：声明核心配置项、默认值与硬边界。
/// </summary>
public static class TenantSettingCatalog
{
    /// <summary>全部内置配置定义。</summary>
    public static readonly IReadOnlyList<TenantSettingDefinition> Definitions =
    [
        new() { Namespace = "login", Key = "maxFailedAttempts", DisplayName = "登录失败锁定次数", Description = "连续密码登录失败达到该次数后锁定账号", ValueType = TenantSettingValueType.Int, DefaultValue = "5", MinValue = 3, MaxValue = 20 },
        new() { Namespace = "login", Key = "lockoutMinutes", DisplayName = "锁定分钟数", Description = "账号锁定持续时间（分钟）", ValueType = TenantSettingValueType.Int, DefaultValue = "15", MinValue = 1, MaxValue = 1440 },
        new() { Namespace = "password", Key = "minLength", DisplayName = "密码最小长度", Description = "设置密码时的最小长度", ValueType = TenantSettingValueType.Int, DefaultValue = "8", MinValue = 6, MaxValue = 128 },
        new() { Namespace = "password", Key = "requireComplexity", DisplayName = "密码复杂度", Description = "是否要求同时包含大小写字母、数字与符号", ValueType = TenantSettingValueType.Bool, DefaultValue = "false" },
        new() { Namespace = "password", Key = "forceChangeOnFirstLogin", DisplayName = "首次登录强制改密", Description = "管理员创建/重置密码的账号标记 MustChangePassword 时是否强制先改密", ValueType = TenantSettingValueType.Bool, DefaultValue = "true" },
        new() { Namespace = "password", Key = "defaultSuffix", DisplayName = "默认密码后缀", Description = "管理员创建用户密码留空或重置默认密码时追加在用户名（中文转拼音）小写后的后缀", ValueType = TenantSettingValueType.String, DefaultValue = "@123456", MaxLength = 32 },
        new() { Namespace = "session", Key = "bindDeviceId", DisplayName = "刷新令牌绑定设备", Description = "是否将刷新令牌绑定到登录请求携带的 device_id，刷新时设备不一致则拒绝", ValueType = TenantSettingValueType.Bool, DefaultValue = "true" },
        new() { Namespace = "token", Key = "accessTokenLifetimeMinutes", DisplayName = "访问令牌有效期（分钟）", Description = "Access Token 有效期", ValueType = TenantSettingValueType.Int, DefaultValue = "60", MinValue = 5, MaxValue = 1440 },
        new() { Namespace = "token", Key = "refreshTokenLifetimeDays", DisplayName = "刷新令牌有效期（天）", Description = "Refresh Token 有效期", ValueType = TenantSettingValueType.Int, DefaultValue = "30", MinValue = 1, MaxValue = 365 },
        new() { Namespace = "sms", Key = "sendIntervalSeconds", DisplayName = "短信发送间隔（秒）", Description = "同手机号同用途最短发送间隔", ValueType = TenantSettingValueType.Int, DefaultValue = "60", MinValue = 15, MaxValue = 600 },
        new() { Namespace = "sms", Key = "dailyLimit", DisplayName = "每日短信上限", Description = "同一手机号每日发送验证码上限", ValueType = TenantSettingValueType.Int, DefaultValue = "5", MinValue = 1, MaxValue = 20 },
        new() { Namespace = "sms", Key = "codeExpirySeconds", DisplayName = "验证码有效期（秒）", Description = "短信验证码过期时间", ValueType = TenantSettingValueType.Int, DefaultValue = "300", MinValue = 30, MaxValue = 1800 },
        new() { Namespace = "sms", Key = "maxAttempts", DisplayName = "验证码最大尝试次数", Description = "单条短信验证码最大错误尝试次数，超过后失效", ValueType = TenantSettingValueType.Int, DefaultValue = "5", MinValue = 1, MaxValue = 20 },
        new() { Namespace = "auth", Key = "allowedLoginMethods", DisplayName = "允许的登录方式", Description = "允许的登录方式列表（password,sms,social）", ValueType = TenantSettingValueType.StringList, DefaultValue = "password,sms,social", AllowedValues = ["password", "sms", "social"] },
        new() { Namespace = "authorization", Key = "rbacEnabled", DisplayName = "启用授权决策（RBAC）", Description = "开启后本租户的业务角色会写入访问令牌的 role 声明；关闭时隐藏业务角色并停止下发，角色与分配数据保留", ValueType = TenantSettingValueType.Bool, DefaultValue = "false" }
    ];

    /// <summary>设置授权决策开关所在命名空间。</summary>
    public const string AuthorizationNamespace = "authorization";

    /// <summary>授权决策开关配置键（rbacEnabled）。</summary>
    public const string RbacEnabledKey = "rbacEnabled";

    /// <summary>获取指定命名空间的定义。</summary>
    public static IReadOnlyList<TenantSettingDefinition> GetNamespace(string @namespace)
    {
        return Definitions.Where(x => string.Equals(x.Namespace, @namespace, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    /// <summary>查找配置定义。</summary>
    public static TenantSettingDefinition? Find(string @namespace, string key)
    {
        return Definitions.FirstOrDefault(x =>
            string.Equals(x.Namespace, @namespace, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Key, key, StringComparison.OrdinalIgnoreCase));
    }
}
