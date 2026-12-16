using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Application.Auth.Keys;

/// <summary>
/// 租户密钥公开信息（不包含私钥/密文）。
/// </summary>
public sealed class TenantKeyInfo
{
    /// <summary>主键。</summary>
    public Guid Id { get; init; }

    /// <summary>JWT kid。</summary>
    public string Kid { get; init; } = string.Empty;

    /// <summary>用途。</summary>
    public TenantKeyPurpose Purpose { get; init; }

    /// <summary>算法。</summary>
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>状态。</summary>
    public TenantKeyStatus Status { get; init; }

    /// <summary>公开证书 PEM。</summary>
    public string PublicCertificatePem { get; init; } = string.Empty;

    /// <summary>证书指纹（SHA-256）。</summary>
    public string Thumbprint { get; init; } = string.Empty;

    /// <summary>生效时间（UTC）。</summary>
    public DateTime NotBefore { get; init; }

    /// <summary>过期时间（UTC）。</summary>
    public DateTime ExpiresAt { get; init; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; init; }
}

/// <summary>
/// 租户密钥管理服务：自动初始化默认密钥、生成轮换、启用、禁用、删除与读取运行时材料。
/// </summary>
public interface ITenantKeyService
{
    /// <summary>确保租户存在可用的签名与加密 Active 密钥（缺失时自动生成）。</summary>
    Task EnsureDefaultKeysAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>列出租户密钥公开信息（自动确保默认密钥存在）。</summary>
    Task<IReadOnlyList<TenantKeyInfo>> ListAsync(Guid tenantId, CancellationToken cancellationToken = default);

    /// <summary>生成新密钥并设为 Active（原 Active 自动降为 Passive）。</summary>
    Task<TenantKeyInfo> GenerateAsync(Guid tenantId, TenantKeyPurpose purpose, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default);

    /// <summary>将指定密钥设为 Active（同用途原 Active 自动降为 Passive）。</summary>
    Task<TenantKeyInfo> ActivateAsync(Guid tenantId, string kid, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default);

    /// <summary>禁用指定密钥（Active 密钥不允许直接禁用，必须先轮换/启用其他密钥）。</summary>
    Task DisableAsync(Guid tenantId, string kid, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default);

    /// <summary>删除指定密钥（Active 密钥不允许删除）。</summary>
    Task DeleteAsync(Guid tenantId, string kid, Guid? actorUserId = null, string? actorUserName = null, string? ipAddress = null, CancellationToken cancellationToken = default);

    /// <summary>读取租户运行时密钥材料（Active + Passive，按用途分组）。</summary>
    Task<TenantKeyMaterial> GetMaterialAsync(Guid tenantId, CancellationToken cancellationToken = default);
}

/// <summary>
/// 租户运行时密钥材料（含公钥/私钥证书对象，仅用于服务端内存）。
/// </summary>
public sealed class TenantKeyMaterial
{
    /// <summary>签名证书（Active + Passive，Active 优先）。</summary>
    public IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> SigningCertificates { get; init; } = Array.Empty<System.Security.Cryptography.X509Certificates.X509Certificate2>();

    /// <summary>加密证书（Active + Passive，Active 优先）。</summary>
    public IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> EncryptionCertificates { get; init; } = Array.Empty<System.Security.Cryptography.X509Certificates.X509Certificate2>();

    /// <summary>kid 到证书的映射。</summary>
    public IReadOnlyDictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2> CertificatesByKid { get; init; } = new Dictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2>();
}
