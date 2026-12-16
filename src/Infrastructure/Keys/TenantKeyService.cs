using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Keys;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Keys;

/// <summary>
/// 租户密钥服务实现：自动生成 RSA 自签证书、信封加密保存 PFX、Active/Passive/Disabled 状态管理与轮换审计。
/// </summary>
public sealed class TenantKeyService : ITenantKeyService
{
    private const int DefaultKeySize = 2048;
    private const int DefaultLifetimeDays = 1825;

    private readonly IdentityDbContext _dbContext;
    private readonly ISecretProtector _secretProtector;
    private readonly TenantKeyMaterialCache _materialCache;
    private readonly IAuditLogService _auditLogService;
    private readonly ILogger<TenantKeyService> _logger;

    /// <summary>构造函数。</summary>
    public TenantKeyService(
        IdentityDbContext dbContext,
        ISecretProtector secretProtector,
        TenantKeyMaterialCache materialCache,
        IAuditLogService auditLogService,
        ILogger<TenantKeyService> logger)
    {
        _dbContext = dbContext;
        _secretProtector = secretProtector;
        _materialCache = materialCache;
        _auditLogService = auditLogService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task EnsureDefaultKeysAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        var changed = await EnsureDefaultKeysCoreAsync(tenantId, cancellationToken);
        if (changed)
            _materialCache.Invalidate(tenantId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<TenantKeyInfo>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        await EnsureDefaultKeysAsync(tenantId, cancellationToken);
        var keys = await _dbContext.TenantKeys
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId)
            .OrderBy(x => x.Purpose)
            .ThenBy(x => x.Status)
            .ThenByDescending(x => x.CreatedAt)
            .ToListAsync(cancellationToken);
        return keys.Select(ToInfo).ToList();
    }

    /// <inheritdoc />
    public async Task<TenantKeyInfo> GenerateAsync(Guid tenantId, TenantKeyPurpose purpose, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken)
            ?? throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        var existingActive = await _dbContext.TenantKeys
            .Where(x => x.TenantId == tenantId && x.Purpose == purpose && x.Status == TenantKeyStatus.Active)
            .ToListAsync(cancellationToken);
        foreach (var key in existingActive)
            key.SetStatus(TenantKeyStatus.Passive);

        var entity = CreateKeyEntity(tenant, purpose, DefaultKeySize, actorUserId);
        _dbContext.TenantKeys.Add(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);
        _materialCache.Invalidate(tenantId);
        var action = existingActive.Count > 0 ? "key.rotate" : "key.generate";
        await _auditLogService.WriteAsync(tenantId, actorUserId, actorUserName, action, "tenant_key", entity.Kid,
            $"生成 {purpose} 密钥，算法 {entity.Algorithm}", ipAddress, cancellationToken);
        _logger.LogInformation("生成租户密钥: TenantId={TenantId}, Kid={Kid}, Purpose={Purpose}", tenantId, entity.Kid, purpose);
        return ToInfo(entity);
    }

    /// <inheritdoc />
    public async Task<TenantKeyInfo> ActivateAsync(Guid tenantId, string kid, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default)
    {
        var entity = await FindKeyAsync(tenantId, kid, cancellationToken);
        if (entity.ExpiresAt <= DateTime.UtcNow)
            throw new AuthOperationException("KEY_EXPIRED", "密钥已过期，不能启用。", 409);
        var others = await _dbContext.TenantKeys
            .Where(x => x.TenantId == tenantId && x.Purpose == entity.Purpose && x.Status == TenantKeyStatus.Active && x.Id != entity.Id)
            .ToListAsync(cancellationToken);
        foreach (var other in others)
            other.SetStatus(TenantKeyStatus.Passive);
        entity.SetStatus(TenantKeyStatus.Active);
        await _dbContext.SaveChangesAsync(cancellationToken);
        _materialCache.Invalidate(tenantId);
        await _auditLogService.WriteAsync(tenantId, actorUserId, actorUserName, "key.activate", "tenant_key", entity.Kid,
            $"启用 {entity.Purpose} 密钥", ipAddress, cancellationToken);
        return ToInfo(entity);
    }

    /// <inheritdoc />
    public async Task DisableAsync(Guid tenantId, string kid, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default)
    {
        var entity = await FindKeyAsync(tenantId, kid, cancellationToken);
        if (entity.Status == TenantKeyStatus.Active)
            throw new AuthOperationException("CANNOT_DISABLE_ACTIVE_KEY", "当前 Active 密钥不允许直接禁用，请先生成或启用新密钥。", 409);
        entity.SetStatus(TenantKeyStatus.Disabled);
        await _dbContext.SaveChangesAsync(cancellationToken);
        _materialCache.Invalidate(tenantId);
        await _auditLogService.WriteAsync(tenantId, actorUserId, actorUserName, "key.disable", "tenant_key", entity.Kid,
            $"禁用 {entity.Purpose} 密钥", ipAddress, cancellationToken);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid tenantId, string kid, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default)
    {
        var entity = await FindKeyAsync(tenantId, kid, cancellationToken);
        if (entity.Status == TenantKeyStatus.Active)
            throw new AuthOperationException("CANNOT_DELETE_ACTIVE_KEY", "当前 Active 密钥不允许删除。", 409);
        _dbContext.TenantKeys.Remove(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);
        _materialCache.Invalidate(tenantId);
        await _auditLogService.WriteAsync(tenantId, actorUserId, actorUserName, "key.delete", "tenant_key", entity.Kid,
            $"删除 {entity.Purpose} 密钥", ipAddress, cancellationToken);
    }

    /// <inheritdoc />
    public async Task<TenantKeyMaterial> GetMaterialAsync(Guid tenantId, CancellationToken cancellationToken = default)
    {
        await EnsureDefaultKeysCoreAsync(tenantId, cancellationToken);
        var keys = await _dbContext.TenantKeys
            .AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.Status != TenantKeyStatus.Disabled)
            .OrderBy(x => x.Status)
            .ThenByDescending(x => x.CreatedAt)
            .ToListAsync(cancellationToken);

        var certificates = new List<X509Certificate2>();
        var byKid = new Dictionary<string, X509Certificate2>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            var pfxBase64 = _secretProtector.Unprotect(key.PrivateKeyEncrypted);
            var pfxBytes = Convert.FromBase64String(pfxBase64);
            var certificate = X509CertificateLoader.LoadPkcs12(pfxBytes, null, X509KeyStorageFlags.EphemeralKeySet);
            certificate.FriendlyName = key.Kid;
            certificates.Add(certificate);
            byKid[key.Kid] = certificate;
        }

        var signingKeys = keys.Where(x => x.Purpose == TenantKeyPurpose.Signing).Select(x => byKid[x.Kid]).ToList();
        var encryptionKeys = keys.Where(x => x.Purpose == TenantKeyPurpose.Encryption).Select(x => byKid[x.Kid]).ToList();
        return new TenantKeyMaterial
        {
            SigningCertificates = signingKeys,
            EncryptionCertificates = encryptionKeys,
            CertificatesByKid = byKid
        };
    }

    /// <summary>确保租户有签名与加密 Active 密钥。</summary>
    private async Task<bool> EnsureDefaultKeysCoreAsync(Guid tenantId, CancellationToken cancellationToken)
    {
        var tenant = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken)
            ?? throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        var existing = await _dbContext.TenantKeys
            .Where(x => x.TenantId == tenantId)
            .ToListAsync(cancellationToken);
        var changed = false;
        foreach (var purpose in new[] { TenantKeyPurpose.Signing, TenantKeyPurpose.Encryption })
        {
            if (existing.Any(x => x.Purpose == purpose && x.Status == TenantKeyStatus.Active))
                continue;
            var entity = CreateKeyEntity(tenant, purpose, DefaultKeySize, null);
            _dbContext.TenantKeys.Add(entity);
            existing.Add(entity);
            changed = true;
        }

        if (changed)
        {
            await _dbContext.SaveChangesAsync(cancellationToken);
            _logger.LogInformation("自动生成租户默认密钥: TenantId={TenantId}", tenantId);
        }
        return changed;
    }

    /// <summary>查找指定租户的密钥，不存在则抛出异常。</summary>
    private async Task<TenantKey> FindKeyAsync(Guid tenantId, string kid, CancellationToken cancellationToken)
    {
        var entity = await _dbContext.TenantKeys.FirstOrDefaultAsync(x => x.TenantId == tenantId && x.Kid == kid, cancellationToken);
        return entity ?? throw new AuthOperationException("KEY_NOT_FOUND", "密钥不存在。", 404);
    }

    /// <summary>创建自签 RSA 证书并生成加密存储的密钥实体。</summary>
    private TenantKey CreateKeyEntity(Tenant tenant, TenantKeyPurpose purpose, int keySize, Guid? createdBy)
    {
        var tempSuffix = Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        using var rsa = RSA.Create(keySize);
        var request = new CertificateRequest(
            $"CN={tenant.Realm}-{purpose.ToString().ToLowerInvariant()}-{tempSuffix}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: false));

        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(DefaultLifetimeDays));
        // Kid 使用证书指纹：与 OpenIddict 生成令牌/JWKS 时的 kid（X509SecurityKey 默认取指纹）保持一致。
        var kid = certificate.Thumbprint;
        var pfx = certificate.Export(X509ContentType.Pfx);
        var privateKeyEncrypted = _secretProtector.Protect(Convert.ToBase64String(pfx));
        var publicPem = certificate.ExportCertificatePem();
        var algorithm = purpose == TenantKeyPurpose.Signing ? "RS256" : "RSA-OAEP";
        return TenantKey.Create(
            tenant.Id,
            kid,
            purpose,
            algorithm,
            publicPem,
            privateKeyEncrypted,
            certificate.NotBefore.ToUniversalTime(),
            certificate.NotAfter.ToUniversalTime(),
            createdBy);
    }

    /// <summary>实体转换为公开信息，计算证书指纹。</summary>
    private static TenantKeyInfo ToInfo(TenantKey entity)
    {
        using var certificate = X509Certificate2.CreateFromPem(entity.PublicCertificatePem);
        return new TenantKeyInfo
        {
            Id = entity.Id,
            Kid = entity.Kid,
            Purpose = entity.Purpose,
            Algorithm = entity.Algorithm,
            Status = entity.Status,
            PublicCertificatePem = entity.PublicCertificatePem,
            Thumbprint = certificate.Thumbprint,
            NotBefore = entity.NotBefore,
            ExpiresAt = entity.ExpiresAt,
            CreatedAt = entity.CreatedAt
        };
    }
}
