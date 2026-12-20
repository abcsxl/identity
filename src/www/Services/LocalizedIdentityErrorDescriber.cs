using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Localization;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 本地化的 Identity 校验错误描述：避免中文界面出现框架自带的英文提示。
/// 通过 DI 覆盖默认 IdentityErrorDescriber 生效。
/// </summary>
public sealed class LocalizedIdentityErrorDescriber : IdentityErrorDescriber
{
    private readonly IStringLocalizer<SharedResource> _localizer;

    /// <summary>构造函数。</summary>
    public LocalizedIdentityErrorDescriber(IStringLocalizer<SharedResource> localizer)
    {
        _localizer = localizer;
    }

    private IdentityError Error(string code, string key, params object[] args)
        => new() { Code = code, Description = _localizer[key, args] };

    /// <inheritdoc />
    public override IdentityError DefaultError() => Error(nameof(DefaultError), "IdentityError.Default");

    /// <inheritdoc />
    public override IdentityError ConcurrencyFailure() => Error(nameof(ConcurrencyFailure), "IdentityError.ConcurrencyFailure");

    /// <inheritdoc />
    public override IdentityError PasswordMismatch() => Error(nameof(PasswordMismatch), "IdentityError.PasswordMismatch");

    /// <inheritdoc />
    public override IdentityError InvalidToken() => Error(nameof(InvalidToken), "IdentityError.InvalidToken");

    /// <inheritdoc />
    public override IdentityError LoginAlreadyAssociated() => Error(nameof(LoginAlreadyAssociated), "IdentityError.LoginAlreadyAssociated");

    /// <inheritdoc />
    public override IdentityError InvalidUserName(string? userName) => Error(nameof(InvalidUserName), "IdentityError.InvalidUserName", userName ?? string.Empty);

    /// <inheritdoc />
    public override IdentityError InvalidEmail(string? email) => Error(nameof(InvalidEmail), "IdentityError.InvalidEmail", email ?? string.Empty);

    /// <inheritdoc />
    public override IdentityError DuplicateUserName(string userName) => Error(nameof(DuplicateUserName), "IdentityError.DuplicateUserName", userName);

    /// <inheritdoc />
    public override IdentityError DuplicateEmail(string email) => Error(nameof(DuplicateEmail), "IdentityError.DuplicateEmail", email);

    /// <inheritdoc />
    public override IdentityError InvalidRoleName(string? role) => Error(nameof(InvalidRoleName), "IdentityError.InvalidRoleName", role ?? string.Empty);

    /// <inheritdoc />
    public override IdentityError DuplicateRoleName(string role) => Error(nameof(DuplicateRoleName), "IdentityError.DuplicateRoleName", role);

    /// <inheritdoc />
    public override IdentityError UserAlreadyHasPassword() => Error(nameof(UserAlreadyHasPassword), "IdentityError.UserAlreadyHasPassword");

    /// <inheritdoc />
    public override IdentityError UserLockoutNotEnabled() => Error(nameof(UserLockoutNotEnabled), "IdentityError.UserLockoutNotEnabled");

    /// <inheritdoc />
    public override IdentityError UserAlreadyInRole(string role) => Error(nameof(UserAlreadyInRole), "IdentityError.UserAlreadyInRole", role);

    /// <inheritdoc />
    public override IdentityError UserNotInRole(string role) => Error(nameof(UserNotInRole), "IdentityError.UserNotInRole", role);

    /// <inheritdoc />
    public override IdentityError PasswordTooShort(int length) => Error(nameof(PasswordTooShort), "IdentityError.PasswordTooShort", length);

    /// <inheritdoc />
    public override IdentityError PasswordRequiresNonAlphanumeric() => Error(nameof(PasswordRequiresNonAlphanumeric), "IdentityError.PasswordRequiresNonAlphanumeric");

    /// <inheritdoc />
    public override IdentityError PasswordRequiresDigit() => Error(nameof(PasswordRequiresDigit), "IdentityError.PasswordRequiresDigit");

    /// <inheritdoc />
    public override IdentityError PasswordRequiresLower() => Error(nameof(PasswordRequiresLower), "IdentityError.PasswordRequiresLower");

    /// <inheritdoc />
    public override IdentityError PasswordRequiresUpper() => Error(nameof(PasswordRequiresUpper), "IdentityError.PasswordRequiresUpper");
}
