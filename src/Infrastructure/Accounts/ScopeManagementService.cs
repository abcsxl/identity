using System.Text.RegularExpressions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Common;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户 Scope 管理服务实现。
/// </summary>
public sealed class ScopeManagementService : IScopeManagementService
{
    private static readonly Regex ScopeNameRegex = new("^[a-z0-9][a-z0-9:._-]{1,120}$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private readonly IdentityDbContext _dbContext;
    private readonly IOpenIddictScopeManager _scopeManager;

    /// <summary>构造函数。</summary>
    public ScopeManagementService(IdentityDbContext dbContext, IOpenIddictScopeManager scopeManager)
    {
        _dbContext = dbContext;
        _scopeManager = scopeManager;
    }

    /// <inheritdoc />
    public async Task<PagedResult<TenantScopeInfo>> ListAsync(Guid tenantId, string? keyword, int page = 1, int pageSize = 20, CancellationToken cancellationToken = default)
    {
        var (currentPage, size) = Paging.Normalize(page, pageSize);
        var query = _dbContext.TenantScopes
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId);
        if (!string.IsNullOrWhiteSpace(keyword))
        {
            var normalized = keyword.Trim().ToUpperInvariant();
            query = query.Where(x => x.Name.ToUpper().Contains(normalized) || x.DisplayName.ToUpper().Contains(normalized));
        }
        var total = await query.CountAsync(cancellationToken);
        var scopes = await query
            .OrderBy(x => x.Name)
            .Skip((currentPage - 1) * size)
            .Take(size)
            .ToListAsync(cancellationToken);
        return new PagedResult<TenantScopeInfo> { Items = scopes.Select(ToInfo).ToList(), Page = currentPage, PageSize = size, Total = total };
    }

    /// <inheritdoc />
    public async Task<TenantScopeInfo> CreateAsync(Guid tenantId, TenantScopeRequest request, CancellationToken cancellationToken = default)
    {
        var name = (request.Name ?? string.Empty).Trim().ToLowerInvariant();
        ValidateName(name);
        if (request.Audiences is null || request.Audiences.Count == 0 || request.Audiences.All(string.IsNullOrWhiteSpace))
            throw new AuthOperationException("SCOPE_AUDIENCE_REQUIRED", "至少需要配置一个受众（Audience）。", 400);
        var exists = await _dbContext.TenantScopes.AnyAsync(x => x.TenantId == tenantId && x.Name == name, cancellationToken);
        if (exists)
            throw new AuthOperationException("SCOPE_EXISTS", "Scope 已存在。", 409);

        var entity = TenantScope.Create(tenantId, name, request.DisplayName ?? name, request.Description, request.Audiences);
        entity.Update(request.DisplayName ?? name, request.Description, request.Audiences, request.IsEnabled);
        _dbContext.TenantScopes.Add(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);
        await EnsureOpenIddictScopeAsync(name, request.DisplayName ?? name, cancellationToken);
        return ToInfo(entity);
    }

    /// <inheritdoc />
    public async Task<TenantScopeInfo> UpdateAsync(Guid tenantId, string name, TenantScopeRequest request, CancellationToken cancellationToken = default)
    {
        var normalizedName = name.Trim().ToLowerInvariant();
        var entity = await _dbContext.TenantScopes.FirstOrDefaultAsync(x => x.TenantId == tenantId && x.Name == normalizedName, cancellationToken)
            ?? throw new AuthOperationException("SCOPE_NOT_FOUND", "Scope 不存在。", 404);
        if (request.Audiences is null || request.Audiences.Count == 0 || request.Audiences.All(string.IsNullOrWhiteSpace))
            throw new AuthOperationException("SCOPE_AUDIENCE_REQUIRED", "至少需要配置一个受众（Audience）。", 400);
        entity.Update(request.DisplayName ?? entity.DisplayName, request.Description, request.Audiences, request.IsEnabled);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return ToInfo(entity);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid tenantId, string name, CancellationToken cancellationToken = default)
    {
        var normalizedName = name.Trim().ToLowerInvariant();
        var entity = await _dbContext.TenantScopes.FirstOrDefaultAsync(x => x.TenantId == tenantId && x.Name == normalizedName, cancellationToken)
            ?? throw new AuthOperationException("SCOPE_NOT_FOUND", "Scope 不存在。", 404);
        _dbContext.TenantScopes.Remove(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);
        // 仅当没有其他租户引用同名 Scope 时删除全局 OpenIddictScope 注册。
        if (!await _dbContext.TenantScopes.AnyAsync(x => x.Name == normalizedName, cancellationToken))
        {
            var openIddictScope = await _scopeManager.FindByNameAsync(normalizedName, cancellationToken);
            if (openIddictScope is not null)
                await _scopeManager.DeleteAsync(openIddictScope, cancellationToken);
        }
    }

    /// <summary>确保自定义 Scope 在 OpenIddict 全局注册，否则令牌端点会以 invalid_scope 拒绝请求。</summary>
    private async Task EnsureOpenIddictScopeAsync(string name, string displayName, CancellationToken cancellationToken)
    {
        if (await _scopeManager.FindByNameAsync(name, cancellationToken) is not null)
            return;
        var descriptor = new OpenIddict.Abstractions.OpenIddictScopeDescriptor
        {
            Name = name,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? name : displayName
        };
        await _scopeManager.CreateAsync(descriptor, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> GetAudiencesForScopesAsync(Guid tenantId, IEnumerable<string> scopes, CancellationToken cancellationToken = default)
    {
        var requested = scopes.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim().ToLowerInvariant()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (requested.Count == 0)
            return Array.Empty<string>();
        var tenantScopes = await _dbContext.TenantScopes
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.IsEnabled)
            .ToListAsync(cancellationToken);
        var audiences = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var scope in tenantScopes.Where(x => requested.Contains(x.Name)))
        {
            foreach (var audience in scope.GetAudienceList())
                audiences.Add(audience);
        }
        return audiences.ToList();
    }

    /// <summary>校验 scope 名称格式。</summary>
    private static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || !ScopeNameRegex.IsMatch(name))
            throw new AuthOperationException("INVALID_SCOPE_NAME", "Scope 名称仅支持小写字母、数字及 : . _ -，长度 2-121。", 400);
    }

    /// <summary>实体转换为公开信息。</summary>
    private static TenantScopeInfo ToInfo(TenantScope entity)
    {
        return new TenantScopeInfo
        {
            Id = entity.Id,
            Name = entity.Name,
            DisplayName = entity.DisplayName,
            Description = entity.Description,
            Audiences = entity.GetAudienceList(),
            IsEnabled = entity.IsEnabled,
            CreatedAt = entity.CreatedAt
        };
    }
}
