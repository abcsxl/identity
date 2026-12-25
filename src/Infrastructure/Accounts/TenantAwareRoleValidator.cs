using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户感知角色校验器：替换 Identity 默认的全局角色名唯一校验，
/// 改为租户内唯一（与 (TenantId, NormalizedName) 复合唯一索引一致），避免不同租户同名角色互相冲突。
/// </summary>
public sealed class TenantAwareRoleValidator : IRoleValidator<ApplicationRole>
{
    private readonly IdentityDbContext _dbContext;
    private readonly ILookupNormalizer _normalizer;

    /// <summary>构造函数。</summary>
    public TenantAwareRoleValidator(IdentityDbContext dbContext, ILookupNormalizer normalizer)
    {
        _dbContext = dbContext;
        _normalizer = normalizer;
    }

    /// <inheritdoc />
    public async Task<IdentityResult> ValidateAsync(RoleManager<ApplicationRole> manager, ApplicationRole role)
    {
        var errors = new List<IdentityError>();
        if (string.IsNullOrWhiteSpace(role.Name))
        {
            errors.Add(new IdentityError { Code = "InvalidRoleName", Description = "角色名称不能为空。" });
        }
        else
        {
            var normalized = _normalizer.NormalizeName(role.Name);
            var duplicated = await _dbContext.Roles.AsNoTracking().AnyAsync(x =>
                x.TenantId == role.TenantId &&
                x.NormalizedName == normalized &&
                x.Id != role.Id);
            if (duplicated)
                errors.Add(new IdentityError { Code = "DuplicateRoleName", Description = $"角色名称 {role.Name} 已在该租户内存在。" });
        }

        return errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed(errors.ToArray());
    }
}
