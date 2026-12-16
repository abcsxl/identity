namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// 外部平台身份提供者实现接口：每个场景一个实现，用平台 code 换取外部身份。
/// </summary>
public interface IExternalAuthProvider
{
    /// <summary>提供者对应的场景标识。</summary>
    string ScenarioKey { get; }

    /// <summary>用客户端提供的 code 换取外部平台身份标识。</summary>
    Task<ExternalIdentity> ExchangeCodeAsync(ProviderRuntimeConfig config, string code, CancellationToken cancellationToken = default);
}

/// <summary>
/// 运行时 Provider 配置：由已保存的公开配置与解密后的 Secret 字典组成。
/// </summary>
public sealed class ProviderRuntimeConfig
{
    /// <summary>公开配置字典。</summary>
    public IReadOnlyDictionary<string, string> Public { get; }

    /// <summary>Secret 配置字典。</summary>
    public IReadOnlyDictionary<string, string> Secrets { get; }

    /// <summary>构造函数。</summary>
    public ProviderRuntimeConfig(IReadOnlyDictionary<string, string> publicConfig, IReadOnlyDictionary<string, string> secrets)
    {
        Public = publicConfig;
        Secrets = secrets;
    }

    /// <summary>获取公开配置，缺失返回 null。</summary>
    public string? GetPublic(string key) => Public.TryGetValue(key, out var value) ? value : null;

    /// <summary>获取必填公开配置。</summary>
    public string GetRequiredPublic(string key)
    {
        var value = GetPublic(key);
        if (string.IsNullOrWhiteSpace(value))
            throw new ExternalAuthException(ExternalAuthError.InvalidConfiguration, $"缺少配置字段: {key}");
        return value;
    }

    /// <summary>获取必填 Secret 配置。</summary>
    public string GetRequiredSecret(string key)
    {
        if (!Secrets.TryGetValue(key, out var value) || string.IsNullOrWhiteSpace(value))
            throw new ExternalAuthException(ExternalAuthError.InvalidConfiguration, $"缺少密钥字段: {key}");
        return value;
    }
}

/// <summary>
/// 外部平台身份结果。
/// </summary>
public sealed record ExternalIdentity(string ProviderKey, string? UnionId, string? DisplayName = null);

/// <summary>
/// 外部认证失败错误类型。
/// </summary>
public enum ExternalAuthError
{
    /// <summary>场景未配置或未启用。</summary>
    NotConfigured = 1,

    /// <summary>配置字段/密钥无效。</summary>
    InvalidConfiguration = 2,

    /// <summary>能力不支持（如主体类型不满足或场景未实现）。</summary>
    CapabilityUnsupported = 3,

    /// <summary>平台 code 无效或过期。</summary>
    InvalidCode = 4,

    /// <summary>上游平台请求失败。</summary>
    UpstreamError = 5,

    /// <summary>场景不支持。</summary>
    ScenarioUnsupported = 6
}

/// <summary>
/// 外部认证异常：携带统一错误类型与中文错误消息，供上层映射统一错误码。
/// </summary>
public sealed class ExternalAuthException : Exception
{
    /// <summary>错误类型。</summary>
    public ExternalAuthError Error { get; }

    /// <summary>构造函数。</summary>
    public ExternalAuthException(ExternalAuthError error, string message) : base(message)
    {
        Error = error;
    }
}

/// <summary>
/// 外部登录运行时解析与调用服务。
/// </summary>
public interface IExternalAuthService
{
    /// <summary>按租户与场景配置调用外部平台 code 换取身份。</summary>
    Task<ExternalIdentity> ExchangeCodeAsync(Guid tenantId, string scenarioKey, string code, CancellationToken cancellationToken = default);
}
