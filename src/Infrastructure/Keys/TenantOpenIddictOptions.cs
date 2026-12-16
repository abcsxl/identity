using System.Collections.Concurrent;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Validation;

namespace abcsxl.identity.Infrastructure.Keys;

/// <summary>
/// 从当前 HttpContext 解析租户上下文与租户级 issuer 的工具方法。
/// </summary>
internal static class TenantOpenIddictContext
{
    /// <summary>Items 中保存租户主键的键名。</summary>
    public const string TenantIdItemKey = "IdentityTenantId";

    /// <summary>Items 中保存租户 Realm 的键名。</summary>
    public const string TenantRealmItemKey = "IdentityTenantRealm";

    /// <summary>读取当前请求租户主键。</summary>
    public static Guid? GetTenantId(IHttpContextAccessor accessor)
    {
        return accessor.HttpContext?.Items.TryGetValue(TenantIdItemKey, out var value) == true && value is Guid tenantId
            ? tenantId
            : null;
    }

    /// <summary>读取当前请求租户 Realm。</summary>
    public static string? GetTenantRealm(IHttpContextAccessor accessor)
    {
        return accessor.HttpContext?.Items.TryGetValue(TenantRealmItemKey, out var value) == true
            ? value as string
            : null;
    }

    /// <summary>拼出租户级 issuer：基础 issuer + /realms/{realm}。</summary>
    public static string BuildTenantIssuer(IConfiguration configuration, string realm)
    {
        var baseIssuer = (configuration["OpenIddict:Issuer"] ?? "http://localhost:7201").TrimEnd('/');
        return $"{baseIssuer}/realms/{realm}";
    }
}

/// <summary>
/// OpenIddict Server 选项后置配置：有租户上下文时替换为租户级 issuer 与租户签名/加密密钥。
/// </summary>
public sealed class TenantOpenIddictServerOptionsPostConfigure : IPostConfigureOptions<OpenIddictServerOptions>
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly TenantKeyMaterialCache _materialCache;
    private readonly IConfiguration _configuration;

    /// <summary>构造函数。</summary>
    public TenantOpenIddictServerOptionsPostConfigure(
        IHttpContextAccessor httpContextAccessor,
        TenantKeyMaterialCache materialCache,
        IConfiguration configuration)
    {
        _httpContextAccessor = httpContextAccessor;
        _materialCache = materialCache;
        _configuration = configuration;
    }

    /// <inheritdoc />
    public void PostConfigure(string? name, OpenIddictServerOptions options)
    {
        var tenantId = TenantOpenIddictContext.GetTenantId(_httpContextAccessor);
        var realm = TenantOpenIddictContext.GetTenantRealm(_httpContextAccessor);
        if (!tenantId.HasValue || string.IsNullOrWhiteSpace(realm))
            return;

        var material = _materialCache.GetOrLoad(tenantId.Value);
        options.Issuer = new Uri(TenantOpenIddictContext.BuildTenantIssuer(_configuration, realm));
        options.SigningCredentials.Clear();
        foreach (var certificate in material.SigningCertificates)
        {
            options.SigningCredentials.Add(new SigningCredentials(new X509SecurityKey(certificate), SecurityAlgorithms.RsaSha256));
        }
        options.EncryptionCredentials.Clear();
        foreach (var certificate in material.EncryptionCertificates)
        {
            options.EncryptionCredentials.Add(new EncryptingCredentials(
                new X509SecurityKey(certificate),
                SecurityAlgorithms.RsaOAEP,
                SecurityAlgorithms.Aes256CbcHmacSha512));
        }
    }
}

/// <summary>
/// OpenIddict Validation 选项后置配置：有租户上下文时替换为租户级 issuer 与租户公开签名密钥。
/// </summary>
public sealed class TenantOpenIddictValidationOptionsPostConfigure : IPostConfigureOptions<OpenIddictValidationOptions>
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly TenantKeyMaterialCache _materialCache;
    private readonly IConfiguration _configuration;

    /// <summary>构造函数。</summary>
    public TenantOpenIddictValidationOptionsPostConfigure(
        IHttpContextAccessor httpContextAccessor,
        TenantKeyMaterialCache materialCache,
        IConfiguration configuration)
    {
        _httpContextAccessor = httpContextAccessor;
        _materialCache = materialCache;
        _configuration = configuration;
    }

    /// <inheritdoc />
    public void PostConfigure(string? name, OpenIddictValidationOptions options)
    {
        var tenantId = TenantOpenIddictContext.GetTenantId(_httpContextAccessor);
        var realm = TenantOpenIddictContext.GetTenantRealm(_httpContextAccessor);
        if (!tenantId.HasValue || string.IsNullOrWhiteSpace(realm))
            return;

        var material = _materialCache.GetOrLoad(tenantId.Value);
        var issuer = new Uri(TenantOpenIddictContext.BuildTenantIssuer(_configuration, realm));
        options.Issuer = issuer;
        options.Configuration = new OpenIddictConfiguration { Issuer = issuer };
        foreach (var certificate in material.SigningCertificates)
        {
            options.Configuration.SigningKeys.Add(new X509SecurityKey(certificate));
        }
    }
}

/// <summary>
/// 按租户缓存 OpenIddict Server 选项的 IOptionsMonitor 实现，密钥轮换后版本变化自动重建。
/// </summary>
public sealed class TenantOpenIddictServerOptionsMonitor : IOptionsMonitor<OpenIddictServerOptions>
{
    private readonly IOptionsFactory<OpenIddictServerOptions> _optionsFactory;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly TenantKeyMaterialCache _materialCache;
    private readonly ConcurrentDictionary<(string Name, Guid TenantId, long Version), Lazy<OpenIddictServerOptions>> _cache = new();

    /// <summary>构造函数。</summary>
    public TenantOpenIddictServerOptionsMonitor(
        IOptionsFactory<OpenIddictServerOptions> optionsFactory,
        IHttpContextAccessor httpContextAccessor,
        TenantKeyMaterialCache materialCache)
    {
        _optionsFactory = optionsFactory;
        _httpContextAccessor = httpContextAccessor;
        _materialCache = materialCache;
    }

    /// <inheritdoc />
    public OpenIddictServerOptions CurrentValue => Get(Options.DefaultName);

    /// <inheritdoc />
    public OpenIddictServerOptions Get(string? name)
    {
        var effectiveName = name ?? Options.DefaultName;
        var tenantId = TenantOpenIddictContext.GetTenantId(_httpContextAccessor) ?? Guid.Empty;
        var version = tenantId == Guid.Empty ? 0 : _materialCache.GetVersion(tenantId);
        var key = (effectiveName, tenantId, version);
        return _cache.GetOrAdd(key, k => new Lazy<OpenIddictServerOptions>(() => _optionsFactory.Create(k.Name))).Value;
    }

    /// <inheritdoc />
    public IDisposable? OnChange(Action<OpenIddictServerOptions, string?> listener) => null;
}

/// <summary>
/// 按租户缓存 OpenIddict Validation 选项的 IOptionsMonitor 实现，密钥轮换后版本变化自动重建。
/// </summary>
public sealed class TenantOpenIddictValidationOptionsMonitor : IOptionsMonitor<OpenIddictValidationOptions>
{
    private readonly IOptionsFactory<OpenIddictValidationOptions> _optionsFactory;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly TenantKeyMaterialCache _materialCache;
    private readonly ConcurrentDictionary<(string Name, Guid TenantId, long Version), Lazy<OpenIddictValidationOptions>> _cache = new();

    /// <summary>构造函数。</summary>
    public TenantOpenIddictValidationOptionsMonitor(
        IOptionsFactory<OpenIddictValidationOptions> optionsFactory,
        IHttpContextAccessor httpContextAccessor,
        TenantKeyMaterialCache materialCache)
    {
        _optionsFactory = optionsFactory;
        _httpContextAccessor = httpContextAccessor;
        _materialCache = materialCache;
    }

    /// <inheritdoc />
    public OpenIddictValidationOptions CurrentValue => Get(Options.DefaultName);

    /// <inheritdoc />
    public OpenIddictValidationOptions Get(string? name)
    {
        var effectiveName = name ?? Options.DefaultName;
        var tenantId = TenantOpenIddictContext.GetTenantId(_httpContextAccessor) ?? Guid.Empty;
        var version = tenantId == Guid.Empty ? 0 : _materialCache.GetVersion(tenantId);
        var key = (effectiveName, tenantId, version);
        return _cache.GetOrAdd(key, k => new Lazy<OpenIddictValidationOptions>(() => _optionsFactory.Create(k.Name))).Value;
    }

    /// <inheritdoc />
    public IDisposable? OnChange(Action<OpenIddictValidationOptions, string?> listener) => null;
}
