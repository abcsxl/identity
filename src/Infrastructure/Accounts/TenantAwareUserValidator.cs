using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户感知用户校验器：用户名唯一性限定在同一租户内，避免不同租户同名/同手机号用户冲突。
/// </summary>
public sealed class TenantAwareUserValidator : IUserValidator<ApplicationUser>
{
    private readonly IdentityDbContext _dbContext;

    /// <summary>构造函数。</summary>
    public TenantAwareUserValidator(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    /// <inheritdoc />
    public async Task<IdentityResult> ValidateAsync(UserManager<ApplicationUser> manager, ApplicationUser user)
    {
        var errors = new List<IdentityError>();
        if (string.IsNullOrWhiteSpace(user.UserName))
        {
            errors.Add(new IdentityError { Code = "InvalidUserName", Description = "用户名不能为空。" });
        }
        else
        {
            var normalized = manager.NormalizeName(user.UserName);
            var duplicate = await _dbContext.Users.AnyAsync(x =>
                x.Id != user.Id && x.TenantId == user.TenantId && x.NormalizedUserName == normalized);
            if (duplicate)
                errors.Add(new IdentityError { Code = "DuplicateUserName", Description = "租户内用户名已存在。" });
        }

        return errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed(errors.ToArray());
    }
}
