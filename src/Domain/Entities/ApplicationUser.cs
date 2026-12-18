using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 认证服务用户实体，基于 ASP.NET Core Identity 并归属到唯一租户。
/// </summary>
public class ApplicationUser : IdentityUser<Guid>
{
    /// <summary>所属租户主键。</summary>
    public Guid TenantId { get; set; }

    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }

    /// <summary>头像地址（可选）。</summary>
    public string? AvatarUrl { get; set; }

    /// <summary>账户是否启用（管理员禁用开关）。</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>是否后台账号（后台账号禁止通过公开/移动端渠道客户端登录）。</summary>
    public bool IsBackendAccount { get; set; }

    /// <summary>是否必须修改密码。</summary>
    public bool MustChangePassword { get; set; }

    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>最后更新时间（UTC）。</summary>
    public DateTime? UpdatedAt { get; set; }

    /// <summary>最后登录时间（UTC）。</summary>
    public DateTime? LastLoginAt { get; set; }

    /// <summary>是否已被合并（被吸收账号软删除标记）。</summary>
    public bool IsMerged { get; private set; }

    /// <summary>后台软删除时间（UTC）；为空表示未删除。</summary>
    public DateTime? DeletedAt { get; set; }

    /// <summary>被合并到的目标账号主键。</summary>
    public Guid? MergedToUserId { get; private set; }

    /// <summary>被合并时间（UTC）。</summary>
    public DateTime? MergedAt { get; private set; }

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private ApplicationUser() { }

    /// <summary>在指定租户下创建新用户。</summary>
    public static ApplicationUser Create(Guid tenantId, string userName, string? displayName = null, string? email = null, string? phoneNumber = null)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("租户标识不能为空。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(userName))
            throw new ArgumentException("用户名不能为空。", nameof(userName));

        return new ApplicationUser
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserName = userName.Trim(),
            DisplayName = displayName?.Trim(),
            Email = email?.Trim(),
            PhoneNumber = phoneNumber?.Trim(),
            IsEnabled = true,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>标记账号已被目标账号吸收合并，并禁用原账号。</summary>
    public void MarkAsMerged(Guid targetUserId)
    {
        if (targetUserId == Guid.Empty || targetUserId == Id)
            throw new ArgumentException("合并目标账号无效。", nameof(targetUserId));
        IsMerged = true;
        MergedToUserId = targetUserId;
        MergedAt = DateTime.UtcNow;
        IsEnabled = false;
        UpdatedAt = DateTime.UtcNow;
    }
}
