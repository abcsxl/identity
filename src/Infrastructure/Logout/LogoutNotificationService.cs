using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Logout;
using abcsxl.identity.Application.Common;
using abcsxl.identity.Infrastructure.Keys;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Logout;

/// <summary>
/// 登出通知实现：读取租户客户端登记的登出地址，用租户签名证书签发 logout token 并 POST 投递。
/// </summary>
public sealed class LogoutNotificationService : ILogoutNotificationService
{
    /// <summary>登出通知专用 HttpClient 名称。</summary>
    public const string HttpClientName = "LogoutNotification";

    private readonly IClientManagementService _clientManagement;
    private readonly IIdentityDirectory _directory;
    private readonly TenantKeyMaterialCache _keyCache;
    private readonly IConfiguration _configuration;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<LogoutNotificationService> _logger;

    /// <summary>构造函数。</summary>
    public LogoutNotificationService(
        IClientManagementService clientManagement,
        IIdentityDirectory directory,
        TenantKeyMaterialCache keyCache,
        IConfiguration configuration,
        IHttpClientFactory httpClientFactory,
        ILogger<LogoutNotificationService> logger)
    {
        _clientManagement = clientManagement;
        _directory = directory;
        _keyCache = keyCache;
        _configuration = configuration;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task NotifyBackchannelAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var clients = await GetClientsAsync(tenantId, cancellationToken);
        var targets = clients.Items.Where(x => !string.IsNullOrWhiteSpace(x.BackchannelLogoutUri)).ToList();
        if (targets.Count == 0)
            return;

        var tenant = (await _directory.GetTenantsAsync(cancellationToken)).FirstOrDefault(x => x.Id == tenantId);
        if (tenant is null)
            return;
        var certificate = _keyCache.GetOrLoad(tenantId).SigningCertificates.FirstOrDefault();
        if (certificate is null)
        {
            _logger.LogWarning("缺少租户签名证书，跳过登出通知：TenantId={TenantId}", tenantId);
            return;
        }

        var issuer = BuildIssuer(tenant.Code);
        var http = _httpClientFactory.CreateClient(HttpClientName);
        foreach (var client in targets)
        {
            try
            {
                var token = LogoutTokenFactory.Create(issuer, client.ClientId, userId, certificate);
                using var response = await http.PostAsync(
                    client.BackchannelLogoutUri!,
                    new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = token }),
                    cancellationToken);
                if (!response.IsSuccessStatusCode)
                    _logger.LogWarning("Back-channel 登出通知失败：ClientId={ClientId}, Status={Status}", client.ClientId, (int)response.StatusCode);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Back-channel 登出通知异常：ClientId={ClientId}", client.ClientId);
            }
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> GetFrontchannelUrisAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var clients = await GetClientsAsync(tenantId, cancellationToken);
        return clients.Items
            .Select(x => x.FrontchannelLogoutUri)
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>读取租户客户端（最多一页上限，足够覆盖登出通知）。</summary>
    private Task<PagedResult<TenantClientInfo>> GetClientsAsync(Guid tenantId, CancellationToken cancellationToken)
        => _clientManagement.ListAsync(tenantId, null, 1, Paging.MaxPageSize, cancellationToken);

    /// <summary>构造租户级 issuer。</summary>
    private string BuildIssuer(string tenantCode)
    {
        var baseUrl = (_configuration["OpenIddict:Issuer"] ?? string.Empty).TrimEnd('/');
        return $"{baseUrl}/tenants/{tenantCode}";
    }
}
