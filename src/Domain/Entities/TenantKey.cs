using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户级签名/加密密钥：公开证书明文保存用于展示与 JWKS，私钥信封加密保存永不返回前端。
/// </summary>
public class TenantKey
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>所属租户主键。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>密钥标识（JWT kid / JWKS kid）。</summary>
    public string Kid { get; private set; } = string.Empty;

    /// <summary>密钥用途。</summary>
    public TenantKeyPurpose Purpose { get; private set; }

    /// <summary>算法标识（如 RS256 / RSA-OAEP）。</summary>
    public string Algorithm { get; private set; } = string.Empty;

    /// <summary>公开证书 PEM。</summary>
    public string PublicCertificatePem { get; private set; } = string.Empty;

    /// <summary>私钥 PFX 的信封加密密文（AES-GCM）。</summary>
    public string PrivateKeyEncrypted { get; private set; } = string.Empty;

    /// <summary>密钥状态。</summary>
    public TenantKeyStatus Status { get; private set; } = TenantKeyStatus.Passive;

    /// <summary>生效时间（UTC）。</summary>
    public DateTime NotBefore { get; private set; }

    /// <summary>过期时间（UTC）。</summary>
    public DateTime ExpiresAt { get; private set; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>创建者用户主键。</summary>
    public Guid? CreatedBy { get; private set; }

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private TenantKey() { }

    /// <summary>创建密钥记录。</summary>
    public static TenantKey Create(
        Guid tenantId,
        string kid,
        TenantKeyPurpose purpose,
        string algorithm,
        string publicCertificatePem,
        string privateKeyEncrypted,
        DateTime notBefore,
        DateTime expiresAt,
        Guid? createdBy)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(kid))
            throw new ArgumentException("密钥标识不能为空。", nameof(kid));
        if (string.IsNullOrWhiteSpace(publicCertificatePem) || string.IsNullOrWhiteSpace(privateKeyEncrypted))
            throw new ArgumentException("密钥材料不能为空。");

        return new TenantKey
        {
            TenantId = tenantId,
            Kid = kid.Trim(),
            Purpose = purpose,
            Algorithm = algorithm,
            PublicCertificatePem = publicCertificatePem,
            PrivateKeyEncrypted = privateKeyEncrypted,
            Status = TenantKeyStatus.Active,
            NotBefore = notBefore,
            ExpiresAt = expiresAt,
            CreatedAt = DateTime.UtcNow,
            CreatedBy = createdBy
        };
    }

    /// <summary>更新加密私钥密文（Secret 迁移用，不改变密钥状态）。</summary>
    public void UpdatePrivateKeyEncrypted(string privateKeyEncrypted)
    {
        if (string.IsNullOrWhiteSpace(privateKeyEncrypted))
            throw new ArgumentException("私钥密文不能为空。", nameof(privateKeyEncrypted));
        PrivateKeyEncrypted = privateKeyEncrypted;
        UpdatedAt = DateTime.UtcNow;
    }

    /// <summary>设置密钥状态。</summary>
    public void SetStatus(TenantKeyStatus status)
    {
        Status = status;
        UpdatedAt = DateTime.UtcNow;
    }
}
