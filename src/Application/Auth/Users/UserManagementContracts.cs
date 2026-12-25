using abcsxl.identity.Application.Common;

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
    /// <summary>是否当前可用（已启用且未合并且未软删除）。</summary>
    public bool IsActive { get; init; }
    /// <summary>是否处于登录锁定状态。</summary>
    public bool IsLockedOut { get; init; }
    /// <summary>软删除时间（UTC）。</summary>
    public DateTime? DeletedAt { get; init; }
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
    /// <summary>可选角色名称列表（必须属于当前租户且可见；仅持有 roles.manage 的调用方可用）。</summary>
    public List<string>? Roles { get; set; }
    /// <summary>是否后台账号。</summary>
    public bool IsBackendAccount { get; set; }
    /// <summary>是否首次登录强制改密，默认 true。</summary>
    public bool MustChangePassword { get; set; } = true;
}

/// <summary>
/// 更新租户用户资料请求（只改资料字段，不动密码与启停状态）。
/// </summary>
public sealed class UpdateTenantUserRequest
{
    /// <summary>展示名称；空值表示清空。</summary>
    public string? DisplayName { get; set; }
    /// <summary>邮箱；空值表示清空。</summary>
    public string? Email { get; set; }
    /// <summary>手机号；空值表示清空，非空时按 E.164 归一化。</summary>
    public string? PhoneNumber { get; set; }
    /// <summary>角色名称列表；null 表示不修改角色，空列表表示清空当前租户内角色（仅持有 roles.manage 的调用方可用）。</summary>
    public List<string>? Roles { get; set; }
}

/// <summary>
/// 服务间用户接口协议常量。
/// </summary>
public static class ServiceUserScopes
{
    /// <summary>服务间用户管理接口所需 scope（仅 service 渠道客户端可申请）。</summary>
    public const string Users = "identity:service-users";
}

/// <summary>
/// 服务间用户查询结果（字段名兼容 OIDC 用户信息语义，供接入方业务服务使用）。
/// </summary>
public sealed class ServiceUserInfo
{
    /// <summary>用户主键。</summary>
    public Guid Id { get; init; }
    /// <summary>OIDC 主体标识（等同用户主键字符串）。</summary>
    public string Sub { get; init; } = string.Empty;
    /// <summary>用户名。</summary>
    public string UserName { get; init; } = string.Empty;
    /// <summary>首选用户名。</summary>
    public string PreferredUsername { get; init; } = string.Empty;
    /// <summary>展示名称。</summary>
    public string? Name { get; init; }
    /// <summary>邮箱。</summary>
    public string? Email { get; init; }
    /// <summary>邮箱是否已确认。</summary>
    public bool EmailVerified { get; init; }
    /// <summary>手机号（E.164）。</summary>
    public string? PhoneNumber { get; init; }
    /// <summary>手机号是否已确认。</summary>
    public bool PhoneNumberVerified { get; init; }
    /// <summary>头像地址。</summary>
    public string? Picture { get; init; }
    /// <summary>账号是否启用。</summary>
    public bool IsEnabled { get; init; }
    /// <summary>账号是否可用（启用且未被合并）。</summary>
    public bool IsActive { get; init; }
}

/// <summary>
/// 租户用户管理服务：列表/创建/重置密码/启停/解锁/服务间查询与注销匿名化。
/// </summary>
public interface IUserManagementService
{
    /// <summary>分页查询租户用户（可按用户名/手机号/邮箱/展示名关键字过滤；默认排除软删除用户）。</summary>
    Task<PagedResult<TenantUserInfo>> ListAsync(Guid tenantId, string? keyword, int page = 1, int pageSize = 20, CancellationToken cancellationToken = default, bool includeDeleted = false);

    /// <summary>按用户主键查询租户用户，不存在返回 null。</summary>
    Task<TenantUserInfo?> FindByIdAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>在租户内按手机号查询可用用户，不存在或已禁用/已合并返回 null。</summary>
    Task<ServiceUserInfo?> FindServiceUserByPhoneAsync(Guid tenantId, string phoneNumber, CancellationToken cancellationToken = default);

    /// <summary>在租户内按邮箱查询可用用户，不存在或已禁用/已合并返回 null。</summary>
    Task<ServiceUserInfo?> FindServiceUserByEmailAsync(Guid tenantId, string email, CancellationToken cancellationToken = default);

    /// <summary>在租户内按用户主键查询可用用户，不存在或已禁用/已合并返回 null。</summary>
    Task<ServiceUserInfo?> FindServiceUserByIdAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>在租户内创建用户并按需授予后台角色。</summary>
    Task<TenantUserInfo> CreateAsync(Guid tenantId, CreateTenantUserRequest request, CancellationToken cancellationToken = default);

    /// <summary>更新租户内用户资料（展示名、邮箱、手机号）。</summary>
    Task<TenantUserInfo> UpdateAsync(Guid tenantId, Guid userId, UpdateTenantUserRequest request, CancellationToken cancellationToken = default);

    /// <summary>重置用户密码并设置 MustChangePassword。</summary>
    Task ResetPasswordAsync(Guid tenantId, Guid userId, string newPassword, bool mustChangePassword = true, CancellationToken cancellationToken = default);

    /// <summary>启用或禁用用户。</summary>
    Task SetEnabledAsync(Guid tenantId, Guid userId, bool enabled, CancellationToken cancellationToken = default);

    /// <summary>清除用户失败计数与锁定状态。</summary>
    Task UnlockAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>注销用户：禁用账号并刷新安全戳以吊销刷新令牌（幂等）。</summary>
    Task DeactivateAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>匿名化用户：清空手机号/邮箱/展示名/头像并替换用户名，刷新安全戳。</summary>
    Task AnonymizeAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>后台软删除用户：标记删除时间并禁用账号、吊销刷新令牌。</summary>
    Task DeleteAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>恢复后台软删除用户：清除删除标记并重新启用。</summary>
    Task RestoreAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);

    /// <summary>彻底删除已软删除用户（物理删除）。</summary>
    Task HardDeleteAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default);
}
