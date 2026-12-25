using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Common;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.Users;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户用户管理服务实现：管理 API/控制台复用，所有操作强制限定在目标租户内。
/// </summary>
public sealed class UserManagementService : IUserManagementService
{
    private readonly IdentityDbContext _dbContext;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IRoleManagementService _roleManagementService;
    private readonly IPhoneNumberNormalizer _phoneNormalizer;

    /// <summary>构造函数。</summary>
    public UserManagementService(
        IdentityDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        IRoleManagementService roleManagementService,
        IPhoneNumberNormalizer phoneNormalizer)
    {
        _dbContext = dbContext;
        _userManager = userManager;
        _roleManagementService = roleManagementService;
        _phoneNormalizer = phoneNormalizer;
    }

    /// <inheritdoc />
    public async Task<PagedResult<TenantUserInfo>> ListAsync(Guid tenantId, string? keyword, int page = 1, int pageSize = 20, CancellationToken cancellationToken = default, bool includeDeleted = false)
    {
        var (currentPage, size) = Paging.Normalize(page, pageSize);
        var query = _dbContext.Users.AsNoTracking().Where(x => x.TenantId == tenantId);
        if (!includeDeleted)
            query = query.Where(x => x.DeletedAt == null);
        if (!string.IsNullOrWhiteSpace(keyword))
        {
            var normalizedKeyword = keyword.Trim();
            var normalizedUpper = normalizedKeyword.ToUpperInvariant();
            query = query.Where(x =>
                (x.UserName != null && x.NormalizedUserName != null && x.NormalizedUserName.Contains(normalizedUpper)) ||
                (x.PhoneNumber != null && x.PhoneNumber.Contains(normalizedKeyword)) ||
                (x.Email != null && x.Email.Contains(normalizedKeyword)) ||
                (x.DisplayName != null && x.DisplayName.Contains(normalizedKeyword)));
        }
        var total = await query.CountAsync(cancellationToken);
        var users = await query.OrderByDescending(x => x.CreatedAt)
            .Skip((currentPage - 1) * size)
            .Take(size)
            .ToListAsync(cancellationToken);
        var result = new List<TenantUserInfo>();
        foreach (var user in users)
            result.Add(await ToInfoAsync(user));
        return new PagedResult<TenantUserInfo> { Items = result, Page = currentPage, PageSize = size, Total = total };
    }

    /// <inheritdoc />
    public async Task<TenantUserInfo?> FindByIdAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await _dbContext.Users.AsNoTracking().FirstOrDefaultAsync(x => x.Id == userId && x.TenantId == tenantId, cancellationToken);
        return user is null ? null : await ToInfoAsync(user);
    }

    /// <inheritdoc />
    public async Task<ServiceUserInfo?> FindServiceUserByPhoneAsync(Guid tenantId, string phoneNumber, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber))
            return null;
        string normalized;
        try
        {
            normalized = _phoneNormalizer.Normalize(phoneNumber);
        }
        catch (AuthOperationException)
        {
            return null;
        }
        var user = await _dbContext.Users.AsNoTracking().FirstOrDefaultAsync(
            x => x.TenantId == tenantId && x.PhoneNumber == normalized && x.IsEnabled && !x.IsMerged,
            cancellationToken);
        return user is null ? null : ToServiceInfo(user);
    }

    /// <inheritdoc />
    public async Task<ServiceUserInfo?> FindServiceUserByEmailAsync(Guid tenantId, string email, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(email))
            return null;
        var trimmed = email.Trim();
        var normalized = _userManager.NormalizeEmail(trimmed) ?? trimmed.ToUpperInvariant();
        var user = await _dbContext.Users.AsNoTracking().FirstOrDefaultAsync(
            x => x.TenantId == tenantId && x.NormalizedEmail == normalized && x.IsEnabled && !x.IsMerged,
            cancellationToken);
        return user is null ? null : ToServiceInfo(user);
    }

    /// <inheritdoc />
    public async Task<ServiceUserInfo?> FindServiceUserByIdAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        if (userId == Guid.Empty)
            return null;
        var user = await _dbContext.Users.AsNoTracking().FirstOrDefaultAsync(
            x => x.TenantId == tenantId && x.Id == userId && x.IsEnabled && !x.IsMerged,
            cancellationToken);
        return user is null ? null : ToServiceInfo(user);
    }

    /// <inheritdoc />
    public async Task<TenantUserInfo> CreateAsync(Guid tenantId, CreateTenantUserRequest request, CancellationToken cancellationToken = default)
    {
        var userName = (request.UserName ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(userName))
            throw new AuthOperationException("INVALID_USERNAME", "用户名不能为空。", 400);
        if (string.IsNullOrWhiteSpace(request.Password))
            throw new AuthOperationException("INVALID_PASSWORD", "初始密码不能为空。", 400);
        var normalizedName = _userManager.NormalizeName(userName);
        if (await _dbContext.Users.AnyAsync(x => x.TenantId == tenantId && x.NormalizedUserName == normalizedName, cancellationToken))
            throw new AuthOperationException("USER_EXISTS", "用户名在该租户下已存在。", 409);

        string? phone = null;
        if (!string.IsNullOrWhiteSpace(request.PhoneNumber))
        {
            try
            {
                phone = _phoneNormalizer.Normalize(request.PhoneNumber);
            }
            catch (AuthOperationException ex)
            {
                throw new AuthOperationException("PHONE_INVALID", ex.Message, 400);
            }
            if (await _dbContext.Users.AnyAsync(x => x.TenantId == tenantId && x.PhoneNumber == phone, cancellationToken))
                throw new AuthOperationException("PHONE_OCCUPIED", "手机号在该租户下已存在。", 409);
        }

        var targetRoles = await ResolveAssignableRolesAsync(tenantId, request.Roles, cancellationToken);
        var user = ApplicationUser.Create(tenantId, userName, request.DisplayName, request.Email, phone);
        // 持有任一控制台角色即视为后台账号（移动端渠道据此拒绝登录），业务角色不改变后台标记。
        user.IsBackendAccount = request.IsBackendAccount || targetRoles.Any(x => x.Kind != RoleKind.TenantBusiness);
        user.MustChangePassword = request.MustChangePassword;

        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            var createResult = await _userManager.CreateAsync(user, request.Password);
            if (!createResult.Succeeded)
            {
                var errors = string.Join("；", createResult.Errors.Select(x => x.Description));
                throw new AuthOperationException("USER_CREATE_FAILED", errors, 400);
            }

            await ReplaceRolesAsync(user, tenantId, targetRoles, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
        return await ToInfoAsync(user);
    }

    /// <inheritdoc />
    public async Task<TenantUserInfo> UpdateAsync(Guid tenantId, Guid userId, UpdateTenantUserRequest request, CancellationToken cancellationToken = default)
    {
        var user = await _dbContext.Users.FirstOrDefaultAsync(x => x.Id == userId && x.TenantId == tenantId, cancellationToken)
            ?? throw new AuthOperationException("USER_NOT_FOUND", "用户不存在。", 404);

        user.DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? null : request.DisplayName.Trim();
        user.Email = string.IsNullOrWhiteSpace(request.Email) ? null : request.Email.Trim();
        user.NormalizedEmail = user.Email is null ? null : _userManager.NormalizeEmail(user.Email);

        string? phone = null;
        if (!string.IsNullOrWhiteSpace(request.PhoneNumber))
        {
            try
            {
                phone = _phoneNormalizer.Normalize(request.PhoneNumber);
            }
            catch (AuthOperationException ex)
            {
                throw new AuthOperationException("PHONE_INVALID", ex.Message, 400);
            }
            if (await _dbContext.Users.AnyAsync(x => x.TenantId == tenantId && x.PhoneNumber == phone && x.Id != userId, cancellationToken))
                throw new AuthOperationException("PHONE_OCCUPIED", "手机号在该租户下已存在。", 409);
        }
        user.PhoneNumber = phone;
        user.UpdatedAt = DateTime.UtcNow;

        // Roles 为 null 表示不修改角色；空列表表示清空该用户在本租户内的角色。
        var targetRoles = request.Roles is null ? null : await ResolveAssignableRolesAsync(tenantId, request.Roles, cancellationToken);
        if (targetRoles is not null && targetRoles.Any(x => x.Kind != RoleKind.TenantBusiness))
            user.IsBackendAccount = true;

        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            var result = await _userManager.UpdateAsync(user);
            if (!result.Succeeded)
            {
                var errors = string.Join("；", result.Errors.Select(x => x.Description));
                throw new AuthOperationException("USER_UPDATE_FAILED", errors, 400);
            }
            if (targetRoles is not null)
                await ReplaceRolesAsync(user, tenantId, targetRoles, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
        return await ToInfoAsync(user);
    }

    /// <inheritdoc />
    public async Task ResetPasswordAsync(Guid tenantId, Guid userId, string newPassword, bool mustChangePassword = true, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        if (string.IsNullOrWhiteSpace(newPassword))
            throw new AuthOperationException("INVALID_PASSWORD", "新密码不能为空。", 400);
        var token = await _userManager.GeneratePasswordResetTokenAsync(user);
        var resetResult = await _userManager.ResetPasswordAsync(user, token, newPassword);
        if (!resetResult.Succeeded)
        {
            var errors = string.Join("；", resetResult.Errors.Select(x => x.Description));
            throw new AuthOperationException("PASSWORD_RESET_FAILED", errors, 400);
        }
        user.MustChangePassword = mustChangePassword;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
    }

    /// <inheritdoc />
    public async Task SetEnabledAsync(Guid tenantId, Guid userId, bool enabled, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        user.IsEnabled = enabled;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
        if (!enabled)
        {
            // 禁用后刷新安全戳，使既有刷新令牌失效。
            await _userManager.UpdateSecurityStampAsync(user);
        }
    }

    /// <inheritdoc />
    public async Task UnlockAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        user.AccessFailedCount = 0;
        user.LockoutEnd = null;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
    }

    /// <inheritdoc />
    public async Task DeactivateAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        user.IsEnabled = false;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
        await _userManager.UpdateSecurityStampAsync(user);
    }

    /// <inheritdoc />
    public async Task AnonymizeAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        // 与旧认证服务匿名化语义保持一致：清空 PII，用户名改为不可识别占位并刷新安全戳。
        user.PhoneNumber = null;
        user.PhoneNumberConfirmed = false;
        user.Email = null;
        user.EmailConfirmed = false;
        user.DisplayName = null;
        user.AvatarUrl = null;
        user.UpdatedAt = DateTime.UtcNow;
        var anonymousUserName = $"deleted-{user.Id:N}"[..24];
        var setUserNameResult = await _userManager.SetUserNameAsync(user, anonymousUserName);
        if (!setUserNameResult.Succeeded)
            throw new AuthOperationException("USER_ANONYMIZE_FAILED", "匿名化用户名失败。", 400);
        await _userManager.UpdateAsync(user);
        await _userManager.UpdateSecurityStampAsync(user);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        user.DeletedAt = DateTime.UtcNow;
        user.IsEnabled = false;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
        await _userManager.UpdateSecurityStampAsync(user);
    }

    /// <inheritdoc />
    public async Task RestoreAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        if (user.DeletedAt == null)
            return;
        user.DeletedAt = null;
        user.IsEnabled = true;
        user.UpdatedAt = DateTime.UtcNow;
        await _userManager.UpdateAsync(user);
        await _userManager.UpdateSecurityStampAsync(user);
    }

    /// <inheritdoc />
    public async Task HardDeleteAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await RequireUserAsync(tenantId, userId, cancellationToken);
        if (user.DeletedAt == null)
            throw new AuthOperationException("USER_NOT_DELETED", "仅已软删除的用户可彻底删除。", 400);
        var result = await _userManager.DeleteAsync(user);
        if (!result.Succeeded)
            throw new AuthOperationException("USER_DELETE_FAILED", string.Join("；", result.Errors.Select(x => x.Description)), 400);
    }

    /// <summary>查找目标租户用户，不存在则抛异常。</summary>
    private async Task<ApplicationUser> RequireUserAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken)
    {
        var user = await _dbContext.Users.FirstOrDefaultAsync(x => x.Id == userId && x.TenantId == tenantId, cancellationToken);
        return user ?? throw new AuthOperationException("USER_NOT_FOUND", "用户不存在。", 404);
    }

    /// <summary>
    /// 解析并校验待分配角色：角色必须属于当前租户且当前可见（普通租户关闭授权决策时隐藏业务角色），
    /// 直接按角色主键写入 UserRoles，避免 Identity 按全局角色名查找串到其他租户的同名角色。
    /// </summary>
    private async Task<List<ApplicationRole>> ResolveAssignableRolesAsync(Guid tenantId, IReadOnlyList<string>? roleNames, CancellationToken cancellationToken)
    {
        if (roleNames is null || roleNames.Count == 0)
            return new List<ApplicationRole>();
        var tenant = await _dbContext.Tenants.AsNoTracking().FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken)
            ?? throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        var normalizedNames = roleNames
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x.Trim().ToUpperInvariant())
            .Distinct()
            .ToList();
        if (normalizedNames.Count == 0)
            return new List<ApplicationRole>();

        var roles = await _dbContext.Roles
            .Where(x => x.TenantId == tenantId && x.NormalizedName != null && normalizedNames.Contains(x.NormalizedName))
            .ToListAsync(cancellationToken);
        if (!tenant.IsMaster && !await _roleManagementService.IsRbacEnabledAsync(tenantId, cancellationToken))
            roles = roles.Where(x => x.Kind != RoleKind.TenantBusiness).ToList();

        var missing = normalizedNames.Except(roles.Select(x => x.NormalizedName!)).ToList();
        if (missing.Count > 0)
            throw new AuthOperationException("ROLE_NOT_FOUND", "角色不存在或不可分配。", 400);
        return roles;
    }

    /// <summary>用目标角色集合替换用户在本租户内的角色关联（仅增删目标租户角色，不触碰其他租户残留数据）。</summary>
    private async Task ReplaceRolesAsync(ApplicationUser user, Guid tenantId, List<ApplicationRole> targetRoles, CancellationToken cancellationToken)
    {
        var tenantRoleIds = await _dbContext.Roles.Where(x => x.TenantId == tenantId).Select(x => x.Id).ToListAsync(cancellationToken);
        var existing = await _dbContext.UserRoles
            .Where(x => x.UserId == user.Id && tenantRoleIds.Contains(x.RoleId))
            .ToListAsync(cancellationToken);
        var targetIds = targetRoles.Select(x => x.Id).ToHashSet();
        var toRemove = existing.Where(x => !targetIds.Contains(x.RoleId)).ToList();
        if (toRemove.Count > 0)
            _dbContext.UserRoles.RemoveRange(toRemove);
        foreach (var role in targetRoles.Where(x => existing.All(e => e.RoleId != x.Id)))
            _dbContext.UserRoles.Add(new IdentityUserRole<Guid> { UserId = user.Id, RoleId = role.Id });
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <summary>实体转换为服务间查询信息。</summary>
    private static ServiceUserInfo ToServiceInfo(ApplicationUser user)
    {
        return new ServiceUserInfo
        {
            Id = user.Id,
            Sub = user.Id.ToString(),
            UserName = user.UserName ?? string.Empty,
            PreferredUsername = user.UserName ?? string.Empty,
            Name = user.DisplayName,
            Email = user.Email,
            EmailVerified = user.EmailConfirmed,
            PhoneNumber = user.PhoneNumber,
            PhoneNumberVerified = user.PhoneNumberConfirmed,
            Picture = user.AvatarUrl,
            IsEnabled = user.IsEnabled,
            IsActive = user.IsEnabled && !user.IsMerged
        };
    }

    /// <summary>实体转换为公开信息。</summary>
    private async Task<TenantUserInfo> ToInfoAsync(ApplicationUser user)
    {
        var roles = await _userManager.GetRolesAsync(user);
        return new TenantUserInfo
        {
            Id = user.Id,
            UserName = user.UserName ?? string.Empty,
            DisplayName = user.DisplayName,
            Email = user.Email,
            PhoneNumber = user.PhoneNumber,
            IsEnabled = user.IsEnabled,
            IsBackendAccount = user.IsBackendAccount,
            MustChangePassword = user.MustChangePassword,
            IsMerged = user.IsMerged,
            IsActive = user.IsEnabled && !user.IsMerged && user.DeletedAt == null,
            IsLockedOut = user.LockoutEnd.HasValue && user.LockoutEnd.Value > DateTimeOffset.UtcNow,
            DeletedAt = user.DeletedAt,
            LockoutEnd = user.LockoutEnd,
            LastLoginAt = user.LastLoginAt,
            Roles = roles.ToList(),
            CreatedAt = user.CreatedAt
        };
    }
}
