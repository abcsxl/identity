namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// 登录能力公开结果：只包含布尔可用性与场景键，绝不包含任何密钥或配置原文。
/// </summary>
public sealed class LoginCapabilities
{
    /// <summary>密码登录是否允许（受 auth.allowedLoginMethods 约束）。</summary>
    public bool Password { get; init; }

    /// <summary>短信验证码登录是否允许（受 auth.allowedLoginMethods 约束）。</summary>
    public bool Sms { get; init; }

    /// <summary>社交登录总开关是否允许（受 auth.allowedLoginMethods 约束）。</summary>
    public bool Social { get; init; }

    /// <summary>各登录场景可用性：必需场景与已启用且配置完整的可选场景。</summary>
    public IReadOnlyDictionary<string, bool> Scenarios { get; init; } = new Dictionary<string, bool>();
}

/// <summary>
/// 登录能力查询服务：合并租户登录方式设置与各 Provider 场景配置，生成前端可用的显隐能力。
/// </summary>
public interface ILoginCapabilityService
{
    /// <summary>按租户读取公开登录能力。</summary>
    Task<LoginCapabilities> GetAsync(Guid tenantId, CancellationToken cancellationToken = default);
}
