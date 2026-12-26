using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Accounts;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Sessions;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 统一认证 API 端点（Minimal API）：短信发码、账号凭据绑定/换绑/解绑、登录方式查询。
/// 登录类 JSON 端点由 AuthApiAdapterMiddleware 适配到 OpenIddict 令牌端点。
/// </summary>
public static class AuthEndpoints
{
    /// <summary>注册认证 API 路由。</summary>
    public static RouteGroupBuilder MapAuthEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/api/auth/login-capabilities", GetLoginCapabilitiesAsync);
        group.MapPost("/api/auth/sms/send-code", SendSmsCodeAsync);
        group.MapPost("/api/auth/password/change", ChangePasswordAsync);
        group.MapGet("/api/account/me", GetMeAsync);
        group.MapPut("/api/account/me/profile", UpdateProfileAsync);
        group.MapPost("/api/account/me/change-password", ChangePasswordByVerifyAsync);
        group.MapGet("/api/account/me/logins", GetLoginsAsync);
        group.MapPost("/api/account/me/phone", BindOrChangePhoneAsync);
        group.MapPost("/api/auth/social/{scenario}/bind", BindSocialAsync);
        group.MapDelete("/api/account/me/social/{scenario}", UnbindSocialAsync);
        group.MapGet("/api/account/me/mfa", GetMfaStatusAsync);
        group.MapPost("/api/account/me/mfa/authenticator", BeginMfaEnrollmentAsync);
        group.MapPost("/api/account/me/mfa/authenticator/verify", VerifyMfaEnrollmentAsync);
        group.MapPost("/api/account/me/mfa/disable", DisableMfaAsync);
        group.MapPost("/api/account/me/mfa/recovery-codes", RegenerateRecoveryCodesAsync);
        group.MapGet("/api/account/me/sessions", ListSessionsAsync);
        group.MapDelete("/api/account/me/sessions/{authorizationId}", RevokeSessionAsync);
        group.MapDelete("/api/account/me/sessions", RevokeAllSessionsAsync);
        return group;
    }

    /// <summary>查询指定客户端的公开登录能力（匿名，仅返回布尔值，不泄露任何密钥或配置）。</summary>
    private static async Task<IResult> GetLoginCapabilitiesAsync(
        string? clientId,
        IIdentityDirectory directory,
        ILoginCapabilityService loginCapabilityService,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(clientId))
            return Results.Json(new { code = "INVALID_CLIENT", message = "缺少 clientId。" }, statusCode: StatusCodes.Status400BadRequest);
        var tenantId = await directory.FindTenantIdByClientIdAsync(clientId, cancellationToken);
        if (!tenantId.HasValue)
            return Results.Json(new { code = "INVALID_CLIENT", message = "客户端未绑定租户。" }, statusCode: StatusCodes.Status400BadRequest);
        var capabilities = await loginCapabilityService.GetAsync(tenantId.Value, cancellationToken);
        return Results.Ok(capabilities);
    }

    /// <summary>发送短信验证码。</summary>
    private static async Task<IResult> SendSmsCodeAsync(
        SendSmsCodeRequest request,
        IIdentityDirectory directory,
        ISmsCodeService smsCodeService,
        IClientPolicyService clientPolicyService,
        CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(request.ClientId))
                return Results.Json(new { code = "INVALID_CLIENT", message = "缺少 clientId。" }, statusCode: StatusCodes.Status400BadRequest);
            var tenantId = await directory.FindTenantIdByClientIdAsync(request.ClientId, cancellationToken);
            if (!tenantId.HasValue)
                return Results.Json(new { code = "INVALID_CLIENT", message = "客户端未绑定租户。" }, statusCode: StatusCodes.Status400BadRequest);
            await clientPolicyService.EnsureUserLoginChannelAsync(tenantId.Value, request.ClientId, cancellationToken);
            if (string.IsNullOrWhiteSpace(request.Phone))
                return Results.Json(new { code = "PHONE_INVALID", message = "手机号格式无效。" }, statusCode: StatusCodes.Status400BadRequest);

            var purpose = ParsePurpose(request.Purpose ?? request.Type);
            var expiresIn = await smsCodeService.SendCodeAsync(tenantId.Value, request.Phone, purpose, cancellationToken);
            return Results.Ok(new { success = true, purpose = PurposeName(purpose), expiresInSeconds = expiresIn });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>修改密码（支持首次登录强制改密场景）：校验当前密码后更新为新密码并清除 MustChangePassword。</summary>
    private static async Task<IResult> ChangePasswordAsync(
        PasswordChangeRequest request,
        IIdentityDirectory directory,
        IPhoneNumberNormalizer phoneNormalizer,
        UserManager<ApplicationUser> userManager,
        IClientPolicyService clientPolicyService,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(request.ClientId))
                return Results.Json(new { code = "INVALID_CLIENT", message = "缺少 clientId。" }, statusCode: StatusCodes.Status400BadRequest);
            var tenantId = await directory.FindTenantIdByClientIdAsync(request.ClientId, cancellationToken);
            if (!tenantId.HasValue)
                return Results.Json(new { code = "INVALID_CLIENT", message = "客户端未绑定租户。" }, statusCode: StatusCodes.Status400BadRequest);
            await clientPolicyService.EnsureUserLoginChannelAsync(tenantId.Value, request.ClientId, cancellationToken);

            var phone = phoneNormalizer.Normalize(request.Phone ?? string.Empty);
            var currentPassword = request.CurrentPassword ?? string.Empty;
            var newPassword = request.NewPassword ?? string.Empty;
            if (string.IsNullOrWhiteSpace(currentPassword) || string.IsNullOrWhiteSpace(newPassword))
                return Results.Json(new { code = "INVALID_PASSWORD", message = "当前密码与新密码不能为空。" }, statusCode: StatusCodes.Status400BadRequest);

            var user = await directory.FindUserByPhoneAsync(tenantId.Value, phone, cancellationToken);
            if (user is null || !user.IsEnabled || user.IsMerged)
                return Results.Json(new { code = "INVALID_CREDENTIALS", message = "手机号或密码错误。" }, statusCode: StatusCodes.Status401Unauthorized);
            await clientPolicyService.EnsureUserLoginAllowedAsync(tenantId.Value, request.ClientId, user, cancellationToken);

            if (!await userManager.CheckPasswordAsync(user, currentPassword))
                return Results.Json(new { code = "INVALID_CREDENTIALS", message = "手机号或密码错误。" }, statusCode: StatusCodes.Status401Unauthorized);

            var changeResult = await userManager.ChangePasswordAsync(user, currentPassword, newPassword);
            if (!changeResult.Succeeded)
            {
                var errors = changeResult.Errors.Select(x => x.Description).ToArray();
                return Results.Json(new { code = "PASSWORD_POLICY_VIOLATION", message = "新密码不符合密码策略。", errors }, statusCode: StatusCodes.Status400BadRequest);
            }

            user.MustChangePassword = false;
            user.UpdatedAt = DateTime.UtcNow;
            await userManager.UpdateAsync(user);
            await auditLogService.WriteAsync(tenantId.Value, user.Id, user.UserName, "account.password.change", "user", user.Id.ToString(), "修改密码", null, cancellationToken);
            await eventPublisher.PublishAsync(AccountEventType.PasswordChanged, tenantId.Value, user.Id, null, null, cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>查询当前登录用户资料。</summary>
    private static async Task<IResult> GetMeAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        return Results.Ok(new
        {
            id = user.Id,
            userName = user.UserName,
            phoneNumber = user.PhoneNumber,
            nickname = user.DisplayName,
            email = user.Email,
            pictureUrl = user.AvatarUrl,
            isActive = user.IsEnabled && !user.IsMerged,
            createdAt = user.CreatedAt,
            lastLoginAt = user.LastLoginAt
        });
    }

    /// <summary>更新当前登录用户资料（昵称映射 DisplayName，头像映射 AvatarUrl，null 字段保持不变）。</summary>
    private static async Task<IResult> UpdateProfileAsync(
        HttpContext httpContext,
        ProfileUpdateRequest request,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        if (request.Nickname is not null)
            user.DisplayName = request.Nickname.Trim();
        if (request.PictureUrl is not null)
            user.AvatarUrl = request.PictureUrl.Trim();
        user.UpdatedAt = DateTime.UtcNow;
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
            return Results.Json(new { success = false, code = "PROFILE_UPDATE_FAILED", message = "更新资料失败。" }, statusCode: StatusCodes.Status400BadRequest);
        return Results.Ok(new { success = true });
    }

    /// <summary>通过短信验证码或当前密码修改登录密码（支持首次登录改密解除）。</summary>
    private static async Task<IResult> ChangePasswordByVerifyAsync(
        HttpContext httpContext,
        ChangePasswordVerifyRequest request,
        UserManager<ApplicationUser> userManager,
        ISmsCodeService smsCodeService,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var newPassword = request.NewPassword ?? string.Empty;
            if (string.IsNullOrWhiteSpace(newPassword))
                throw new AuthOperationException("INVALID_PASSWORD", "新密码不能为空。", 400);
            if (request.ConfirmNewPassword is not null && !string.Equals(request.ConfirmNewPassword, newPassword, StringComparison.Ordinal))
                throw new AuthOperationException("PASSWORD_MISMATCH", "两次输入的新密码不一致。", 400);

            if (!string.IsNullOrWhiteSpace(request.VerifyCode))
            {
                if (string.IsNullOrWhiteSpace(user.PhoneNumber))
                    throw new AuthOperationException("PHONE_NOT_BOUND", "当前账号未绑定手机号。", 409);
                await smsCodeService.ValidateAndConsumeAsync(user.TenantId, user.PhoneNumber, SmsPurpose.ResetPassword, request.VerifyCode, cancellationToken);
            }
            else if (!string.IsNullOrWhiteSpace(request.CurrentPassword))
            {
                if (!await userManager.CheckPasswordAsync(user, request.CurrentPassword))
                    throw new AuthOperationException("INVALID_CREDENTIALS", "当前密码错误。", 401);
            }
            else
            {
                throw new AuthOperationException("VERIFY_REQUIRED", "请提供短信验证码或当前密码。", 400);
            }

            var token = await userManager.GeneratePasswordResetTokenAsync(user);
            var reset = await userManager.ResetPasswordAsync(user, token, newPassword);
            if (!reset.Succeeded)
            {
                var errors = reset.Errors.Select(x => x.Description).ToArray();
                throw new AuthOperationException("PASSWORD_POLICY_VIOLATION", "新密码不符合密码策略：" + string.Join("；", errors), 400);
            }
            user.MustChangePassword = false;
            user.UpdatedAt = DateTime.UtcNow;
            await userManager.UpdateAsync(user);
            await auditLogService.WriteAsync(user.TenantId, user.Id, user.UserName, "account.password.change", "user", user.Id.ToString(), "修改密码", null, cancellationToken);
            await eventPublisher.PublishAsync(AccountEventType.PasswordChanged, user.TenantId, user.Id, null, null, cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { success = false, code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>查询当前账号已绑定登录方式。</summary>
    private static async Task<IResult> GetLoginsAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var logins = await accountService.GetLoginsAsync(user.TenantId, user.Id, cancellationToken);
            return Results.Ok(new
            {
                phoneNumber = logins.PhoneNumber,
                phoneBound = !string.IsNullOrWhiteSpace(logins.PhoneNumber),
                logins = logins.Logins.Select(x => new { provider = x.Provider, displayName = x.DisplayName })
            });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>绑定或换绑当前账号手机号。</summary>
    private static async Task<IResult> BindOrChangePhoneAsync(
        HttpContext httpContext,
        PhoneRequest request,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var mode = string.IsNullOrWhiteSpace(request.Mode) ? "bind" : request.Mode.Trim().ToLowerInvariant();
            if (mode == "bind")
            {
                var result = await accountService.BindPhoneAsync(user.TenantId, user.Id, request.Phone ?? string.Empty, request.Code ?? string.Empty, cancellationToken);
                return Results.Ok(new { success = result.Success, resultType = result.ResultType, phoneNumber = result.PhoneNumber, sessionsRevoked = result.SessionsRevoked });
            }
            if (mode == "change")
            {
                var result = await accountService.ChangePhoneAsync(
                    user.TenantId,
                    user.Id,
                    request.Phone ?? string.Empty,
                    request.OldCode ?? string.Empty,
                    request.NewCode ?? request.Code ?? string.Empty,
                    request.VerifyProvider,
                    request.VerifyCode,
                    cancellationToken);
                return Results.Ok(new { success = result.Success, resultType = result.ResultType, phoneNumber = result.PhoneNumber, sessionsRevoked = result.SessionsRevoked });
            }
            return Results.Json(new { code = "INVALID_MODE", message = "mode 仅支持 bind 或 change。" }, statusCode: StatusCodes.Status400BadRequest);
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>为当前登录账号绑定第三方身份（必要时吸收空号）。</summary>
    private static async Task<IResult> BindSocialAsync(
        HttpContext httpContext,
        string scenario,
        SocialBindRequest request,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            var result = await accountService.BindSocialAsync(user.TenantId, user.Id, scenario, request.Code ?? string.Empty, cancellationToken);
            return Results.Ok(new
            {
                success = result.Success,
                scenarioKey = result.ScenarioKey,
                merged = result.Merged,
                mergedAuthUserId = result.MergedAuthUserId,
                message = result.Message
            });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
        catch (Application.Auth.Providers.ExternalAuthException ex)
        {
            return Results.Json(new { code = MapExternalError(ex.Error), message = ex.Message }, statusCode: ex.Error == Application.Auth.Providers.ExternalAuthError.UpstreamError ? StatusCodes.Status502BadGateway : StatusCodes.Status400BadRequest);
        }
    }

    /// <summary>解绑当前账号第三方身份。</summary>
    private static async Task<IResult> UnbindSocialAsync(
        HttpContext httpContext,
        string scenario,
        UserManager<ApplicationUser> userManager,
        IAccountService accountService,
        CancellationToken cancellationToken)
    {
        try
        {
            var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
            if (user is null)
                return Results.Unauthorized();
            await accountService.UnbindSocialAsync(user.TenantId, user.Id, scenario, cancellationToken);
            return Results.Ok(new { success = true });
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { code = ex.Code, message = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>校验 Bearer access_token 并加载当前用户。</summary>
    private static async Task<ApplicationUser?> GetCurrentUserAsync(HttpContext httpContext, UserManager<ApplicationUser> userManager, CancellationToken cancellationToken)
    {
        var authResult = await httpContext.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
            return null;
        var subject = authResult.Principal.FindFirstValue(OpenIddictConstants.Claims.Subject);
        if (!Guid.TryParse(subject, out var userId))
            return null;
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.IsMerged)
            return null;
        var tokenTenant = authResult.Principal.FindFirstValue("tenant_id");
        if (!string.IsNullOrWhiteSpace(tokenTenant) && Guid.TryParse(tokenTenant, out var tenantId) && tenantId != user.TenantId)
            return null;
        return user;
    }

    /// <summary>解析短信用途字符串。</summary>
    private static SmsPurpose ParsePurpose(string? purpose)
    {
        return (purpose ?? "login").Trim().ToLowerInvariant() switch
        {
            "login" => SmsPurpose.Login,
            "bind" => SmsPurpose.Bind,
            "change_old" or "changeold" => SmsPurpose.ChangeOld,
            "change_new" or "changenew" => SmsPurpose.ChangeNew,
            "reset_password" or "resetpassword" => SmsPurpose.ResetPassword,
            _ => throw new AuthOperationException("INVALID_PURPOSE", "不支持的验证码用途。")
        };
    }

    /// <summary>把验证码用途转回对外字符串。</summary>
    private static string PurposeName(SmsPurpose purpose) => purpose switch
    {
        SmsPurpose.Login => "login",
        SmsPurpose.Bind => "bind",
        SmsPurpose.ChangeOld => "change_old",
        SmsPurpose.ChangeNew => "change_new",
        SmsPurpose.ResetPassword => "reset_password",
        _ => purpose.ToString().ToLowerInvariant()
    };

    /// <summary>映射外部平台错误码。</summary>
    private static string MapExternalError(Application.Auth.Providers.ExternalAuthError error)
    {
        return error switch
        {
            Application.Auth.Providers.ExternalAuthError.NotConfigured => "PROVIDER_NOT_CONFIGURED",
            Application.Auth.Providers.ExternalAuthError.InvalidConfiguration => "PROVIDER_INVALID_CONFIG",
            Application.Auth.Providers.ExternalAuthError.CapabilityUnsupported => "PROVIDER_CAPABILITY_UNSUPPORTED",
            Application.Auth.Providers.ExternalAuthError.ScenarioUnsupported => "PROVIDER_NOT_SUPPORTED",
            Application.Auth.Providers.ExternalAuthError.InvalidCode => "SOCIAL_INVALID_CODE",
            _ => "PROVIDER_UPSTREAM_ERROR"
        };
    }

    /// <summary>认证器（TOTP）显示名称，写入 otpauth URI。</summary>
    private const string MfaIssuer = "Open IdentityServer";

    /// <summary>查询当前账号的多因素认证状态。</summary>
    private static async Task<IResult> GetMfaStatusAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        var key = await userManager.GetAuthenticatorKeyAsync(user);
        var recoveryCodesLeft = await userManager.CountRecoveryCodesAsync(user);
        return Results.Ok(new
        {
            enabled = user.TwoFactorEnabled,
            hasAuthenticator = !string.IsNullOrEmpty(key),
            recoveryCodesLeft
        });
    }

    /// <summary>开始认证器绑定：生成（或复用）密钥并返回 otpauth URI。</summary>
    private static async Task<IResult> BeginMfaEnrollmentAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        var key = await userManager.GetAuthenticatorKeyAsync(user);
        if (string.IsNullOrEmpty(key))
        {
            await userManager.ResetAuthenticatorKeyAsync(user);
            key = await userManager.GetAuthenticatorKeyAsync(user);
        }
        if (string.IsNullOrEmpty(key))
            return Results.Json(new { code = "MFA_KEY_FAILED", message = "生成认证器密钥失败。" }, statusCode: StatusCodes.Status500InternalServerError);
        var account = Uri.EscapeDataString(user.UserName ?? user.Id.ToString());
        var issuer = Uri.EscapeDataString(MfaIssuer);
        var otpauthUri = $"otpauth://totp/{issuer}:{account}?secret={key}&issuer={issuer}&digits=6";
        return Results.Ok(new { secret = key, otpauthUri });
    }

    /// <summary>校验认证器验证码并启用 MFA，返回一次性恢复码。</summary>
    private static async Task<IResult> VerifyMfaEnrollmentAsync(
        HttpContext httpContext,
        MfaCodeRequest request,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        var code = NormalizeCode(request.Code);
        if (code.Length == 0)
            return Invalid("MFA_CODE_REQUIRED", "验证码不能为空。");
        if (string.IsNullOrEmpty(await userManager.GetAuthenticatorKeyAsync(user)))
            return Invalid("MFA_NOT_STARTED", "请先生成认证器密钥。");
        var valid = await userManager.VerifyTwoFactorTokenAsync(user, userManager.Options.Tokens.AuthenticatorTokenProvider, code);
        if (!valid)
            return Invalid("MFA_CODE_INVALID", "验证码无效。");
        user.TwoFactorEnabled = true;
        await userManager.UpdateAsync(user);
        var recoveryCodes = await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
        return Results.Ok(new { success = true, recoveryCodes });
    }

    /// <summary>关闭 MFA：需当前密码或有效验证码，成功后清除认证器密钥。</summary>
    private static async Task<IResult> DisableMfaAsync(
        HttpContext httpContext,
        MfaDisableRequest request,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        if (!string.IsNullOrWhiteSpace(request.Password))
        {
            if (!await userManager.CheckPasswordAsync(user, request.Password))
                return Invalid("INVALID_CREDENTIALS", "密码错误。");
        }
        else if (!string.IsNullOrWhiteSpace(request.Code))
        {
            var valid = await userManager.VerifyTwoFactorTokenAsync(user, userManager.Options.Tokens.AuthenticatorTokenProvider, NormalizeCode(request.Code));
            if (!valid)
                return Invalid("MFA_CODE_INVALID", "验证码无效。");
        }
        else
        {
            return Invalid("MFA_VERIFY_REQUIRED", "请输入当前密码或验证码。");
        }
        await userManager.ResetAuthenticatorKeyAsync(user);
        user.TwoFactorEnabled = false;
        await userManager.UpdateAsync(user);
        return Results.Ok(new { success = true });
    }

    /// <summary>重新生成一次性恢复码（需有效认证器验证码）。</summary>
    private static async Task<IResult> RegenerateRecoveryCodesAsync(
        HttpContext httpContext,
        MfaCodeRequest request,
        UserManager<ApplicationUser> userManager,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        var valid = await userManager.VerifyTwoFactorTokenAsync(user, userManager.Options.Tokens.AuthenticatorTokenProvider, NormalizeCode(request.Code));
        if (!valid)
            return Invalid("MFA_CODE_INVALID", "验证码无效。");
        var recoveryCodes = await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
        return Results.Ok(new { success = true, recoveryCodes });
    }

    /// <summary>去掉验证码中的空格。</summary>
    private static string NormalizeCode(string? code) => (code ?? string.Empty).Replace(" ", string.Empty).Trim();

    /// <summary>列出当前账号的有效会话。</summary>
    private static async Task<IResult> ListSessionsAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        IUserSessionService sessionService,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        return Results.Ok(new { sessions = await sessionService.ListAsync(user.Id, cancellationToken) });
    }

    /// <summary>吊销当前账号的指定会话。</summary>
    private static async Task<IResult> RevokeSessionAsync(
        HttpContext httpContext,
        string authorizationId,
        UserManager<ApplicationUser> userManager,
        IUserSessionService sessionService,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        var revoked = await sessionService.RevokeAsync(user.Id, authorizationId, cancellationToken);
        return revoked
            ? Results.Ok(new { success = true })
            : Results.Json(new { code = "SESSION_NOT_FOUND", message = "会话不存在。" }, statusCode: StatusCodes.Status404NotFound);
    }

    /// <summary>吊销当前账号全部会话。</summary>
    private static async Task<IResult> RevokeAllSessionsAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        IUserSessionService sessionService,
        CancellationToken cancellationToken)
    {
        var user = await GetCurrentUserAsync(httpContext, userManager, cancellationToken);
        if (user is null)
            return Results.Unauthorized();
        await sessionService.RevokeAllAsync(user.Id, cancellationToken);
        return Results.Ok(new { success = true });
    }

    /// <summary>构造统一的 400 错误响应。</summary>
    private static IResult Invalid(string code, string message)
        => Results.Json(new { code, message }, statusCode: StatusCodes.Status400BadRequest);

    /// <summary>短信发送请求。</summary>
    public sealed record SendSmsCodeRequest(string? ClientId, string? Phone, string? Purpose, string? Type = null);

    /// <summary>手机号绑定/换绑请求。</summary>
    public sealed record PhoneRequest(string? Mode, string? Phone, string? Code, string? OldCode, string? NewCode, string? VerifyProvider = null, string? VerifyCode = null);

    /// <summary>资料更新请求。</summary>
    public sealed record ProfileUpdateRequest(string? Nickname, string? PictureUrl);

    /// <summary>验证码/当前密码改密请求。</summary>
    public sealed record ChangePasswordVerifyRequest(string? VerifyCode, string? CurrentPassword, string? NewPassword, string? ConfirmNewPassword);

    /// <summary>第三方绑定请求。</summary>
    public sealed record SocialBindRequest(string? Code);

    /// <summary>修改密码请求。</summary>
    public sealed record PasswordChangeRequest(string? ClientId, string? Phone, string? CurrentPassword, string? NewPassword);

    /// <summary>MFA 验证码请求。</summary>
    public sealed record MfaCodeRequest(string? Code);

    /// <summary>关闭 MFA 请求：密码或验证码二选一。</summary>
    public sealed record MfaDisableRequest(string? Code, string? Password);
}
