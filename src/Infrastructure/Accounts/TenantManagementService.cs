using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.TenantManagement;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户管理服务实现：参照成熟 IdP 的域管理模型，创建租户时同时创建初始租户管理员。
/// </summary>
public sealed class TenantManagementService : ITenantManagementService
{
    private readonly IdentityDbContext _dbContext;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IRolePresetSeeder _rolePresetSeeder;
    private readonly IPhoneNumberNormalizer _phoneNormalizer;

    /// <summary>构造函数。</summary>
    public TenantManagementService(
        IdentityDbContext dbContext,
        UserManager<ApplicationUser> userManager,
        IRolePresetSeeder rolePresetSeeder,
        IPhoneNumberNormalizer phoneNormalizer)
    {
        _dbContext = dbContext;
        _userManager = userManager;
        _rolePresetSeeder = rolePresetSeeder;
        _phoneNormalizer = phoneNormalizer;
    }

    /// <inheritdoc />
    public async Task<TenantCreateResult> CreateWithAdminAsync(TenantCreateRequest request, CancellationToken cancellationToken = default)
    {
        var code = (request.Code ?? string.Empty).Trim().ToLowerInvariant();
        var displayName = (request.DisplayName ?? string.Empty).Trim();
        var adminUserName = (request.AdminUserName ?? string.Empty).Trim();
        var adminPassword = request.AdminPassword ?? string.Empty;

        if (string.IsNullOrWhiteSpace(code))
            throw new AuthOperationException("INVALID_CODE", "租户标识不能为空。", 400);
        if (string.IsNullOrWhiteSpace(displayName))
            throw new AuthOperationException("INVALID_DISPLAY_NAME", "租户名称不能为空。", 400);
        if (!System.Text.RegularExpressions.Regex.IsMatch(code, "^[a-z0-9][a-z0-9-]{1,62}$"))
            throw new AuthOperationException("INVALID_CODE", "租户标识仅支持小写字母、数字与中划线，长度 2-63。", 400);
        if (string.IsNullOrWhiteSpace(adminUserName))
            throw new AuthOperationException("INVALID_ADMIN_USERNAME", "初始租户管理员用户名不能为空。", 400);
        if (string.IsNullOrWhiteSpace(adminPassword))
            throw new AuthOperationException("INVALID_ADMIN_PASSWORD", "初始租户管理员密码不能为空。", 400);

        var exists = await _dbContext.Tenants.AnyAsync(x => x.Code.ToLower() == code, cancellationToken);
        if (exists)
            throw new AuthOperationException("TENANT_EXISTS", "租户标识已存在。", 409);

        string? adminPhone = null;
        if (!string.IsNullOrWhiteSpace(request.AdminPhoneNumber))
        {
            try
            {
                adminPhone = _phoneNormalizer.Normalize(request.AdminPhoneNumber);
            }
            catch (AuthOperationException ex)
            {
                throw new AuthOperationException("PHONE_INVALID", ex.Message, 400);
            }
        }

        await using var transaction = await _dbContext.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            var tenant = Tenant.Create(code, displayName, request.Description);
            _dbContext.Tenants.Add(tenant);
            _dbContext.TenantProfiles.Add(TenantProfile.CreateDefault(tenant.Id));
            await _dbContext.SaveChangesAsync(cancellationToken);
            // 新租户自动预置三个控制台角色（tenant_admin/tenant_operator/tenant_auditor）及固定权限。
            await _rolePresetSeeder.SeedAsync(tenant, cancellationToken);

            var tenantAdminRole = await _dbContext.Roles.FirstOrDefaultAsync(
                x => x.TenantId == tenant.Id && x.NormalizedName == AdminPermissions.TenantAdminRole.ToUpperInvariant(),
                cancellationToken);
            if (tenantAdminRole is null)
                throw new AuthOperationException("ROLE_CREATE_FAILED", "预置租户管理员角色创建失败。", 500);

            var admin = ApplicationUser.Create(tenant.Id, adminUserName, request.AdminDisplayName, request.AdminEmail, adminPhone);
            admin.IsBackendAccount = true;
            admin.MustChangePassword = request.MustChangePassword;
            var createResult = await _userManager.CreateAsync(admin, adminPassword);
            if (!createResult.Succeeded)
                throw new AuthOperationException("USER_CREATE_FAILED", "创建初始租户管理员失败：" + string.Join("；", createResult.Errors.Select(x => x.Description)), 400);
            // 直接写入 UserRoles，避免 Identity 按全局角色名查找串到其他租户的同名 tenant_admin 角色。
            _dbContext.UserRoles.Add(new IdentityUserRole<Guid> { UserId = admin.Id, RoleId = tenantAdminRole.Id });
            await _dbContext.SaveChangesAsync(cancellationToken);

            await transaction.CommitAsync(cancellationToken);
            return new TenantCreateResult
            {
                Tenant = tenant,
                AdminUserId = admin.Id,
                AdminUserName = admin.UserName ?? adminUserName
            };
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task<Tenant> UpdateAsync(Guid tenantId, string displayName, string? description, bool isEnabled, CancellationToken cancellationToken = default)
    {
        var tenant = await _dbContext.Tenants.FirstOrDefaultAsync(x => x.Id == tenantId, cancellationToken);
        if (tenant is null)
            throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在。", 404);
        if (tenant.IsMaster && !isEnabled)
            throw new AuthOperationException("SYSTEM_TENANT_PROTECTED", "系统租户不允许停用。", 409);

        tenant.Update(displayName, description, isEnabled);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return tenant;
    }
}
