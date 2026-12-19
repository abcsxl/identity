using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Common;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace abcsxl.identity.Infrastructure.Clients;

/// <summary>
/// 租户客户端管理服务实现：创建/更新 OpenIddict 客户端权限、回调、密钥，并同步 TenantClientPolicy。
/// </summary>
public sealed class ClientManagementService : IClientManagementService
{
    private readonly IdentityDbContext _dbContext;
    private readonly IOpenIddictApplicationManager _applicationManager;
    private readonly IHostEnvironment _environment;

    /// <summary>构造函数。</summary>
    public ClientManagementService(IdentityDbContext dbContext, IOpenIddictApplicationManager applicationManager, IHostEnvironment environment)
    {
        _dbContext = dbContext;
        _applicationManager = applicationManager;
        _environment = environment;
    }

    /// <inheritdoc />
    public async Task<PagedResult<TenantClientInfo>> ListAsync(Guid tenantId, string? keyword, int page = 1, int pageSize = 20, CancellationToken cancellationToken = default)
    {
        var (currentPage, size) = Paging.Normalize(page, pageSize);
        var query = _dbContext.TenantClientPolicies
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId);
        if (!string.IsNullOrWhiteSpace(keyword))
        {
            var normalized = keyword.Trim().ToUpperInvariant();
            query = query.Where(x => x.ClientId.ToUpper().Contains(normalized));
        }
        var total = await query.CountAsync(cancellationToken);
        var policies = await query
            .OrderBy(x => x.ClientId)
            .Skip((currentPage - 1) * size)
            .Take(size)
            .ToListAsync(cancellationToken);
        var result = new List<TenantClientInfo>();
        foreach (var policy in policies)
        {
            var application = await _applicationManager.FindByClientIdAsync(policy.ClientId, cancellationToken);
            if (application is null)
                continue;
            var descriptor = new OpenIddictApplicationDescriptor();
            await _applicationManager.PopulateAsync(descriptor, application, cancellationToken);
            result.Add(ToInfo(descriptor, policy));
        }
        return new PagedResult<TenantClientInfo> { Items = result, Page = currentPage, PageSize = size, Total = total };
    }

    /// <inheritdoc />
    public async Task<TenantClientInfo> CreateAsync(Guid tenantId, TenantClientRequest request, CancellationToken cancellationToken = default)
    {
        var clientId = (request.ClientId ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(clientId))
            throw new AuthOperationException("INVALID_CLIENT_ID", "ClientId 不能为空。", 400);
        if (await _applicationManager.FindByClientIdAsync(clientId, cancellationToken) is not null)
            throw new AuthOperationException("CLIENT_EXISTS", "ClientId 已存在。", 409);
        if (await _dbContext.TenantClientPolicies.AnyAsync(x => x.ClientId == clientId, cancellationToken))
            throw new AuthOperationException("CLIENT_EXISTS", "ClientId 策略已存在。", 409);

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? clientId : request.DisplayName.Trim(),
            ClientType = ResolveClientType(request.ClientType),
            ConsentType = ConsentTypes.Implicit
        };
        ApplyClientSettings(descriptor, request, isCreate: true);
        await _applicationManager.CreateAsync(descriptor, cancellationToken);

        var application = await _dbContext.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>()
            .FirstOrDefaultAsync(x => x.ClientId == clientId, cancellationToken);
        if (application is not null)
        {
            _dbContext.Entry(application).Property("TenantId").CurrentValue = tenantId;
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        var policy = await UpsertPolicyAsync(tenantId, clientId, request);
        var refreshed = await _applicationManager.FindByClientIdAsync(clientId, cancellationToken);
        var populated = new OpenIddictApplicationDescriptor();
        if (refreshed is not null)
            await _applicationManager.PopulateAsync(populated, refreshed, cancellationToken);
        return ToInfo(populated, policy);
    }

    /// <inheritdoc />
    public async Task<TenantClientInfo> UpdateAsync(Guid tenantId, string clientId, TenantClientRequest request, CancellationToken cancellationToken = default)
    {
        var normalizedClientId = clientId.Trim();
        var policy = await _dbContext.TenantClientPolicies.FirstOrDefaultAsync(x => x.ClientId == normalizedClientId, cancellationToken);
        if (policy is null || policy.TenantId != tenantId)
            throw new AuthOperationException("CLIENT_NOT_FOUND", "客户端不存在。", 404);
        var application = await _applicationManager.FindByClientIdAsync(normalizedClientId, cancellationToken)
            ?? throw new AuthOperationException("CLIENT_NOT_FOUND", "客户端不存在。", 404);

        var descriptor = new OpenIddictApplicationDescriptor();
        await _applicationManager.PopulateAsync(descriptor, application, cancellationToken);
        descriptor.DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? descriptor.DisplayName ?? normalizedClientId : request.DisplayName.Trim();
        descriptor.ClientType = ResolveClientType(request.ClientType ?? descriptor.ClientType);
        ApplyClientSettings(descriptor, request, isCreate: false, existingClientType: descriptor.ClientType);
        await _applicationManager.UpdateAsync(application, descriptor, cancellationToken);

        var updatedPolicy = await UpsertPolicyAsync(tenantId, normalizedClientId, request);
        return ToInfo(descriptor, updatedPolicy);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid tenantId, string clientId, CancellationToken cancellationToken = default)
    {
        var normalizedClientId = clientId.Trim();
        var policy = await _dbContext.TenantClientPolicies.FirstOrDefaultAsync(x => x.ClientId == normalizedClientId, cancellationToken);
        if (policy is null || policy.TenantId != tenantId)
            throw new AuthOperationException("CLIENT_NOT_FOUND", "客户端不存在。", 404);
        var application = await _applicationManager.FindByClientIdAsync(normalizedClientId, cancellationToken);
        if (application is not null)
            await _applicationManager.DeleteAsync(application, cancellationToken);
        _dbContext.TenantClientPolicies.Remove(policy);
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <summary>按请求重建权限集合、回调地址与 PKCE 要求。</summary>
    private static void ApplyClientSettings(OpenIddictApplicationDescriptor descriptor, TenantClientRequest request, bool isCreate, string? existingClientType = null)
    {
        var clientType = descriptor.ClientType;
        var isPublic = string.Equals(clientType, ClientTypes.Public, StringComparison.OrdinalIgnoreCase);
        if (isPublic)
        {
            descriptor.ClientSecret = null;
        }
        else if (!string.IsNullOrWhiteSpace(request.ClientSecret))
        {
            descriptor.ClientSecret = request.ClientSecret;
        }
        else if (isCreate)
        {
            throw new AuthOperationException("CLIENT_SECRET_REQUIRED", "机密客户端必须设置 ClientSecret。", 400);
        }
        else if (string.Equals(existingClientType, ClientTypes.Public, StringComparison.OrdinalIgnoreCase))
        {
            throw new AuthOperationException("CLIENT_SECRET_REQUIRED", "从公开客户端切换为机密客户端必须设置 ClientSecret。", 400);
        }

        var grantTypes = request.AllowedGrantTypes is { Count: > 0 }
            ? request.AllowedGrantTypes.Select(x => x.Trim().ToLowerInvariant()).Distinct().ToList()
            : new List<string> { "authorization_code", "refresh_token" };
        var permissions = BuildPermissions(grantTypes, request.Scopes ?? new List<string>());
        descriptor.Permissions.Clear();
        foreach (var permission in permissions)
            descriptor.Permissions.Add(permission);

        descriptor.Requirements.Clear();
        if (grantTypes.Contains("authorization_code"))
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);

        descriptor.RedirectUris.Clear();
        foreach (var redirectUri in request.RedirectUris ?? new List<string>())
        {
            if (!string.IsNullOrWhiteSpace(redirectUri))
                descriptor.RedirectUris.Add(new Uri(redirectUri.Trim()));
        }
        descriptor.PostLogoutRedirectUris.Clear();
        foreach (var logoutUri in request.PostLogoutRedirectUris ?? new List<string>())
        {
            if (!string.IsNullOrWhiteSpace(logoutUri))
                descriptor.PostLogoutRedirectUris.Add(new Uri(logoutUri.Trim()));
        }
    }

    /// <summary>构建 OpenIddict 客户端权限集合。</summary>
    private static HashSet<string> BuildPermissions(IReadOnlyList<string> grantTypes, IReadOnlyList<string> scopes)
    {
        var permissions = new HashSet<string>
        {
            Permissions.Endpoints.Token,
            Permissions.Endpoints.Revocation
        };
        foreach (var grantType in grantTypes)
        {
            switch (grantType)
            {
                case "authorization_code":
                    permissions.Add(Permissions.Endpoints.Authorization);
                    permissions.Add(Permissions.Endpoints.EndSession);
                    permissions.Add(Permissions.GrantTypes.AuthorizationCode);
                    permissions.Add(Permissions.ResponseTypes.Code);
                    break;
                case "refresh_token":
                    permissions.Add(Permissions.GrantTypes.RefreshToken);
                    break;
                case "password":
                    permissions.Add(Permissions.GrantTypes.Password);
                    break;
                case "client_credentials":
                    permissions.Add(Permissions.GrantTypes.ClientCredentials);
                    break;
                default:
                    permissions.Add(Permissions.Prefixes.GrantType + grantType);
                    break;
            }
        }
        foreach (var scope in scopes)
        {
            if (!string.IsNullOrWhiteSpace(scope))
                permissions.Add(Permissions.Prefixes.Scope + scope.Trim().ToLowerInvariant());
        }
        return permissions;
    }

    /// <summary>创建或更新客户端渠道策略。</summary>
    private async Task<TenantClientPolicy> UpsertPolicyAsync(Guid tenantId, string clientId, TenantClientRequest request)
    {
        var channel = Enum.TryParse<ClientChannel>(request.Channel?.Trim(), true, out var parsedChannel)
            ? parsedChannel
            : ClientChannel.Public;
        var allowBackendAccounts = request.AllowBackendAccounts ?? (channel == ClientChannel.Admin);
        var backchannelLogoutUri = NormalizeOptionalUri(request.BackchannelLogoutUri, "后端登出通知地址");
        var frontchannelLogoutUri = NormalizeOptionalUri(request.FrontchannelLogoutUri, "浏览器登出通知地址");
        var policy = await _dbContext.TenantClientPolicies.FirstOrDefaultAsync(x => x.ClientId == clientId);
        if (policy is null)
        {
            policy = TenantClientPolicy.Create(tenantId, clientId, channel, allowBackendAccounts, backchannelLogoutUri, frontchannelLogoutUri);
            _dbContext.TenantClientPolicies.Add(policy);
        }
        else
        {
            policy.Update(channel, allowBackendAccounts, backchannelLogoutUri, frontchannelLogoutUri);
        }
        await _dbContext.SaveChangesAsync();
        return policy;
    }

    /// <summary>校验可选的登出通知地址：必须为 http/https 绝对地址，且不得指向内网探测地址。</summary>
    private string? NormalizeOptionalUri(string? value, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var trimmed = value.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            throw new AuthOperationException("INVALID_LOGOUT_URI", $"{fieldName}必须是 http/https 绝对地址。", 400);
        // 阻止把登出通知当成内网探测器：云元数据与链路本地地址一律拒绝。
        if (uri.Host is "169.254.169.254" or "metadata.google.internal"
            || uri.Host.StartsWith("169.254.", StringComparison.Ordinal)
            || uri.Host.StartsWith("fe80", StringComparison.OrdinalIgnoreCase))
            throw new AuthOperationException("INVALID_LOGOUT_URI", $"{fieldName}不允许指向链路本地或元数据地址。", 400);
        // 生产环境不允许回环地址，开发环境保留便于本机联调。
        if (!_environment.IsDevelopment() && uri.IsLoopback)
            throw new AuthOperationException("INVALID_LOGOUT_URI", $"{fieldName}在生产环境不允许指向回环地址。", 400);
        return trimmed;
    }

    /// <summary>解析客户端类型，仅支持 public/confidential。</summary>
    private static string ResolveClientType(string? clientType)
    {
        if (string.Equals(clientType?.Trim(), ClientTypes.Public, StringComparison.OrdinalIgnoreCase))
            return ClientTypes.Public;
        if (string.IsNullOrWhiteSpace(clientType) || string.Equals(clientType.Trim(), ClientTypes.Confidential, StringComparison.OrdinalIgnoreCase))
            return ClientTypes.Confidential;
        throw new AuthOperationException("INVALID_CLIENT_TYPE", "客户端类型仅支持 public 或 confidential。", 400);
    }

    /// <summary>Populate 后的描述符转换为公开信息（从权限解析 grant/scope）。</summary>
    private static TenantClientInfo ToInfo(OpenIddictApplicationDescriptor descriptor, TenantClientPolicy policy)
    {
        var grants = new List<string>();
        var scopes = new List<string>();
        foreach (var permission in descriptor.Permissions)
        {
            if (permission.StartsWith(Permissions.Prefixes.GrantType, StringComparison.OrdinalIgnoreCase))
                grants.Add(permission[Permissions.Prefixes.GrantType.Length..]);
            else if (permission.StartsWith(Permissions.Prefixes.Scope, StringComparison.OrdinalIgnoreCase))
                scopes.Add(permission[Permissions.Prefixes.Scope.Length..]);
            else if (permission == Permissions.GrantTypes.AuthorizationCode)
                AddUnique(grants, "authorization_code");
            else if (permission == Permissions.GrantTypes.RefreshToken)
                AddUnique(grants, "refresh_token");
            else if (permission == Permissions.GrantTypes.Password)
                AddUnique(grants, "password");
            else if (permission == Permissions.GrantTypes.ClientCredentials)
                AddUnique(grants, "client_credentials");
        }
        return new TenantClientInfo
        {
            ClientId = descriptor.ClientId ?? policy.ClientId,
            DisplayName = descriptor.DisplayName ?? descriptor.ClientId ?? policy.ClientId,
            ClientType = string.Equals(descriptor.ClientType, ClientTypes.Public, StringComparison.OrdinalIgnoreCase) ? "public" : "confidential",
            Channel = policy.Channel,
            AllowBackendAccounts = policy.AllowBackendAccounts,
            SecretConfigured = !string.IsNullOrWhiteSpace(descriptor.ClientSecret),
            AllowedGrantTypes = grants.Distinct().OrderBy(x => x).ToList(),
            Scopes = scopes.Distinct().OrderBy(x => x).ToList(),
            RedirectUris = descriptor.RedirectUris.Select(x => x.ToString()).ToList(),
            PostLogoutRedirectUris = descriptor.PostLogoutRedirectUris.Select(x => x.ToString()).ToList(),
            BackchannelLogoutUri = policy.BackchannelLogoutUri,
            FrontchannelLogoutUri = policy.FrontchannelLogoutUri
        };
    }

    /// <summary>向列表添加不重复项。</summary>
    private static void AddUnique(List<string> list, string value)
    {
        if (!list.Contains(value, StringComparer.OrdinalIgnoreCase))
            list.Add(value);
    }
}
