using abcsxl.identity.Domain.Enums;

namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 短信验证码记录：只保存验证码哈希，支持有效期、尝试次数与单次消费。
/// </summary>
public class SmsCode
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>租户主键。</summary>
    public Guid TenantId { get; private set; }

    /// <summary>手机号（E.164）。</summary>
    public string PhoneNumber { get; private set; } = string.Empty;

    /// <summary>验证码用途。</summary>
    public SmsPurpose Purpose { get; private set; }

    /// <summary>验证码哈希（HMAC-SHA256），不保存明文。</summary>
    public string CodeHash { get; private set; } = string.Empty;

    /// <summary>已尝试验证次数。</summary>
    public int Attempts { get; private set; }

    /// <summary>最大尝试次数。</summary>
    public int MaxAttempts { get; private set; } = 5;

    /// <summary>是否已消费/作废。</summary>
    public bool IsUsed { get; private set; }

    /// <summary>过期时间（UTC）。</summary>
    public DateTime ExpiresAt { get; private set; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; private set; } = DateTime.UtcNow;

    /// <summary>消费/作废时间（UTC）。</summary>
    public DateTime? UsedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private SmsCode() { }

    /// <summary>创建新的验证码记录。</summary>
    public static SmsCode Create(Guid tenantId, string phoneNumber, SmsPurpose purpose, string codeHash, int maxAttempts, DateTime expiresAt)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(phoneNumber))
            throw new ArgumentException("手机号不能为空。", nameof(phoneNumber));
        if (string.IsNullOrWhiteSpace(codeHash))
            throw new ArgumentException("验证码哈希不能为空。", nameof(codeHash));

        return new SmsCode
        {
            TenantId = tenantId,
            PhoneNumber = phoneNumber,
            Purpose = purpose,
            CodeHash = codeHash,
            MaxAttempts = maxAttempts,
            ExpiresAt = expiresAt,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>判断验证码当前是否有效（未消费、未过期、未超次）。</summary>
    public bool IsValid(DateTime utcNow) => !IsUsed && ExpiresAt > utcNow && Attempts < MaxAttempts;

    /// <summary>记录一次错误尝试；达到最大次数时自动作废。</summary>
    public void RecordFailedAttempt()
    {
        Attempts++;
        if (Attempts >= MaxAttempts)
        {
            IsUsed = true;
            UsedAt = DateTime.UtcNow;
        }
    }

    /// <summary>标记验证码已消费/作废。</summary>
    public void MarkUsed()
    {
        IsUsed = true;
        UsedAt = DateTime.UtcNow;
    }
}
