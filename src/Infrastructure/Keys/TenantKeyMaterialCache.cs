using System.Collections.Concurrent;
using abcsxl.identity.Application.Auth.Keys;
using Microsoft.Extensions.DependencyInjection;

namespace abcsxl.identity.Infrastructure.Keys;

/// <summary>
/// 租户密钥材料内存缓存：为 OpenIddict 同步 options 构建提供键材料，并在轮换后失效。
/// </summary>
public sealed class TenantKeyMaterialCache
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ConcurrentDictionary<Guid, CacheEntry> _entries = new();
    private readonly ConcurrentDictionary<Guid, long> _versions = new();
    private long _globalVersion;

    /// <summary>构造函数。</summary>
    public TenantKeyMaterialCache(IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    /// <summary>获取租户当前缓存版本号（用于 options 缓存键）。</summary>
    public long GetVersion(Guid tenantId)
    {
        return _versions.TryGetValue(tenantId, out var version) ? version : 0;
    }

    /// <summary>同步获取或加载租户密钥材料（首次加载会确保默认密钥存在）。</summary>
    public TenantKeyMaterial GetOrLoad(Guid tenantId)
    {
        if (_entries.TryGetValue(tenantId, out var entry))
            return entry.Material;

        using var scope = _scopeFactory.CreateScope();
        var keyService = scope.ServiceProvider.GetRequiredService<ITenantKeyService>();
        var material = keyService.GetMaterialAsync(tenantId).GetAwaiter().GetResult();
        var version = Interlocked.Increment(ref _globalVersion);
        _versions[tenantId] = version;
        _entries[tenantId] = new CacheEntry(version, material);
        return material;
    }

    /// <summary>密钥发生变更后使租户缓存失效。</summary>
    public void Invalidate(Guid tenantId)
    {
        _entries.TryRemove(tenantId, out _);
        _versions[tenantId] = Interlocked.Increment(ref _globalVersion);
    }

    /// <summary>缓存条目。</summary>
    private sealed record CacheEntry(long Version, TenantKeyMaterial Material);
}
