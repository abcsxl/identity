namespace abcsxl.identity.Application.Auth.Users;

/// <summary>
/// 租户用户公开信息（不返回密码哈希）。
/// </summary>
public sealed class TenantUserInfo
{
    /// <summary>用户主键。</summary>
    public Guid Id { get; init; }
    /// <summary>用户名。</summary>
    public string UserName { get; init; } = string.Empty;
    /// <summary>展示名称。</summary>
    public string? DisplayName { get; init; }
    /// <summary>邮箱。</summary>
    public string? Email { get; init; }
    /// <summary>手机号（E.164）。</summary>
    public string? PhoneNumber { get; init; }
    /// <summary>是否启用。</summary>
    public bool IsEnabled { get; init; }
    /// <summary>是否后台账号。</summary>
    public bool IsBackendAccount { get; init; }
    /// <summary>是否必须修改密码。</summary>
    public bool MustChangePassword { get; init; }
    /// <summary>是否已合并。</summary>
    public bool IsMerged { get; init; }
    /// <summary>锁定结束时间（UTC）。</summary>
    public DateTimeOffset? LockoutEnd { get; init; }
    /// <summary>最后登录时间（UTC）。</summary>
    public DateTime? LastLoginAt { get; init; }
    /// <summary>角色列表。</summary>
    public IReadOnlyList<string> Roles { get; init; } = Array.Empty<string>();
    /// <summary>创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; init; }
}

/// <summary>
/// 创建租户用户请求。
/// </summary>
public sealed class CreateTenantUserRequest
{
    /// <summary>用户名。</summary>
    public string? UserName { get; set; }
    /// <summary>初始密码。</summary>
    public string? Password { get; set; }
    /// <summary>展示名称。</summary>
    public string? DisplayName { get; set; }
    /// <summary>邮箱。</summary>
    public string? Email { get; set; }
    /// <summary>手机号。</summary>
    public string? PhoneNumber { get; set; }
    /// <summary>可选角色。</summary>
    public string? Role { get; set; }
    /// <summary>是否后台账号。</summary>
    public bool IsBackendAccount { get; set; }
    /// <summary>是否首次登录强制改密，默认 true。</summary>
    public bool MustChangePassword { get; set; } = true;
}

/// <summary>
/// 租户用户管理服务：列表/创建/重置密码/启停/解锁。
/// </summary>
public interface IUserManagementService
{
    /// <summary>查询租户用户（可按用户名/手机号/邮箱关键字过滤）。</summary>
    Task<IReadOnlyList<TenantUserInfo>> ListAsync(Guid tenantId, string? keyword, int take = 100, CancellationToken cancellationToken = default);

    /// <summary>在租户内创建用户并按需授予后台角色。</summary>
    Task<TenantUserInfo> CreateAsync(Guid tenantId, CreateTenantUserRequest request, CancellationToken cancellationToken = default);

    /// <summary>重置用户密码并设置 MustChangePassword。</summary>
    Task ResetPasswordAsync(Guid tenantId, Guid userId, string newPassword, bool mustChangePassword = true, CancellationToken cancellationToken = default);

    /// <summary>启用或禁用用户。</summary>
    Task SetEnabledAsync(Guid tenantId, Guid userId, bool enabled, CancellationToken cancellationToken = default);

    /// <summary>清除用户失败计数与锁定状态。</summary>
    Task UnlockAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);
}
