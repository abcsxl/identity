using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 租户感知密码校验器：基础 Identity 策略只保留最低限制，实际规则从租户设置读取。
/// password.minLength 默认 8；password.requireComplexity 默认 false，开启后要求同时包含
/// 大写字母、小写字母、数字与符号。这样租户设置里的密码策略才是唯一生效口径。
/// </summary>
public sealed class TenantPasswordValidator : IPasswordValidator<ApplicationUser>
{
    private readonly ITenantSettingsService _settingsService;

    /// <summary>构造函数。</summary>
    public TenantPasswordValidator(ITenantSettingsService settingsService)
    {
        _settingsService = settingsService;
    }

    /// <summary>按用户所属租户的密码设置校验密码。</summary>
    public async Task<IdentityResult> ValidateAsync(UserManager<ApplicationUser> manager, ApplicationUser user, string? password)
    {
        if (string.IsNullOrEmpty(password))
            return IdentityResult.Failed(new IdentityError { Code = "PasswordRequired", Description = "密码不能为空。" });

        var minLength = 8;
        var requireComplexity = false;
        if (user.TenantId != Guid.Empty)
        {
            var settings = await _settingsService.GetNamespaceAsync(user.TenantId, "password");
            if (settings.TryGetValue("minLength", out var rawLength) && int.TryParse(rawLength, out var parsedLength))
                minLength = Math.Clamp(parsedLength, 6, 128);
            if (settings.TryGetValue("requireComplexity", out var rawComplexity) && bool.TryParse(rawComplexity, out var parsedComplexity))
                requireComplexity = parsedComplexity;
        }

        var errors = new List<IdentityError>();
        if (password.Length < minLength)
            errors.Add(new IdentityError { Code = "PasswordTooShort", Description = $"密码长度至少为 {minLength} 位。" });

        if (requireComplexity)
        {
            if (!password.Any(char.IsUpper))
                errors.Add(new IdentityError { Code = "PasswordRequiresUpper", Description = "密码必须包含大写字母。" });
            if (!password.Any(char.IsLower))
                errors.Add(new IdentityError { Code = "PasswordRequiresLower", Description = "密码必须包含小写字母。" });
            if (!password.Any(char.IsDigit))
                errors.Add(new IdentityError { Code = "PasswordRequiresDigit", Description = "密码必须包含数字。" });
            if (password.All(char.IsLetterOrDigit))
                errors.Add(new IdentityError { Code = "PasswordRequiresNonAlphanumeric", Description = "密码必须包含符号。" });
        }

        return errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed(errors.ToArray());
    }
}
