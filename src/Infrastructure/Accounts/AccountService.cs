using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Accounts;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 账号凭据服务实现：手机号绑定/换绑、第三方绑定/解绑、登录方式查询与空号吸收合并。
/// </summary>
public sealed class AccountService : IAccountService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IIdentityDirectory _directory;
    private readonly ISmsCodeService _smsCodeService;
    private readonly IPhoneNumberNormalizer _phoneNormalizer;
    private readonly IExternalAuthService _externalAuthService;
    private readonly IProviderScenarioRegistry _providerRegistry;
    private readonly IAuditLogService _auditLogService;
    private readonly IAccountEventPublisher _eventPublisher;
    private readonly ILogger<AccountService> _logger;

    /// <summary>构造函数。</summary>
    public AccountService(
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ISmsCodeService smsCodeService,
        IPhoneNumberNormalizer phoneNormalizer,
        IExternalAuthService externalAuthService,
        IProviderScenarioRegistry providerRegistry,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        ILogger<AccountService> logger)
    {
        _userManager = userManager;
        _directory = directory;
        _smsCodeService = smsCodeService;
        _phoneNormalizer = phoneNormalizer;
        _externalAuthService = externalAuthService;
        _providerRegistry = providerRegistry;
        _auditLogService = auditLogService;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<PhoneOperationResult> BindPhoneAsync(Guid tenantId, Guid userId, string phoneNumber, string code, CancellationToken cancellationToken = default)
    {
        var user = await GetActiveUserAsync(tenantId, userId, cancellationToken);
        if (!string.IsNullOrWhiteSpace(user.PhoneNumber))
            throw new AuthOperationException("PHONE_ALREADY_BOUND", "当前账号已绑定手机号，请使用换绑流程。", 409);

        var normalizedPhone = _phoneNormalizer.Normalize(phoneNumber);
        var owner = await _directory.FindUserByPhoneAsync(tenantId, normalizedPhone, cancellationToken);
        if (owner is not null && owner.Id != user.Id)
        {
            // 撞号：先只校验验证码不消费，再按当前账号是否可吸收空号返回不同错误码。
            await _smsCodeService.PeekValidateAsync(tenantId, normalizedPhone, SmsPurpose.Bind, code, cancellationToken);
            if (await IsAbsorbableEmptyAccountAsync(user))
                throw new AuthOperationException("PHONE_OCCUPIED_CAN_MERGE", "该手机号已被其他账号使用，可确认合并当前账号。", 409);
            throw new AuthOperationException("PHONE_OCCUPIED", "该手机号已被其他账号使用。", 409);
        }

        await _smsCodeService.ValidateAndConsumeAsync(tenantId, normalizedPhone, SmsPurpose.Bind, code, cancellationToken);
        user.PhoneNumber = normalizedPhone;
        user.PhoneNumberConfirmed = true;
        user.UpdatedAt = DateTime.UtcNow;
        await SaveUserOrThrowAsync(user);
        await _auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "account.phone.bind", "user", user.Id.ToString(), $"绑定手机号 {MaskPhone(normalizedPhone)}");
        await _eventPublisher.PublishAsync(AccountEventType.PhoneBound, tenantId, user.Id, null, null, cancellationToken);
        _logger.LogInformation("绑定手机号成功: TenantId={TenantId}, UserId={UserId}", tenantId, userId);
        return new PhoneOperationResult { Success = true, ResultType = "bound", PhoneNumber = normalizedPhone, SessionsRevoked = false };
    }

    /// <inheritdoc />
    public async Task<PhoneOperationResult> ChangePhoneAsync(Guid tenantId, Guid userId, string newPhoneNumber, string oldCode, string newCode, string? verifyScenarioKey = null, string? verifyCode = null, CancellationToken cancellationToken = default)
    {
        var user = await GetActiveUserAsync(tenantId, userId, cancellationToken);
        if (string.IsNullOrWhiteSpace(user.PhoneNumber))
            throw new AuthOperationException("PHONE_NOT_BOUND", "当前账号未绑定手机号。", 409);

        var normalizedNew = _phoneNormalizer.Normalize(newPhoneNumber);
        if (string.Equals(user.PhoneNumber, normalizedNew, StringComparison.Ordinal))
            throw new AuthOperationException("PHONE_SAME", "新手机号不能与当前手机号相同。");

        var owner = await _directory.FindUserByPhoneAsync(tenantId, normalizedNew, cancellationToken);
        if (owner is not null && owner.Id != user.Id)
            throw new AuthOperationException("PHONE_OCCUPIED", "该手机号已被其他账号使用。", 409);

        var ownerVerifiedBySocial = false;
        if (!string.IsNullOrWhiteSpace(verifyScenarioKey) && !string.IsNullOrWhiteSpace(verifyCode))
        {
            var metadata = _providerRegistry.Find(verifyScenarioKey)
                ?? throw new AuthOperationException("PROVIDER_NOT_FOUND", "不支持的验证方式。", 400);
            if (metadata.ProviderKey == "phone")
                throw new AuthOperationException("PROVIDER_NOT_FOUND", "不支持的验证方式。", 400);
            var externalIdentity = await _externalAuthService.ExchangeCodeAsync(tenantId, metadata.ScenarioKey, verifyCode, cancellationToken);
            var userLogins = await _userManager.GetLoginsAsync(user);
            ownerVerifiedBySocial = userLogins.Any(x =>
                string.Equals(x.LoginProvider, metadata.ScenarioKey, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(x.ProviderKey, externalIdentity.ProviderKey, StringComparison.Ordinal));
            if (!ownerVerifiedBySocial)
                throw new AuthOperationException("SOCIAL_VERIFY_FAILED", "第三方验证失败，请重新授权。", 400);
        }

        // 双验证码先只校验不消费，两个都通过后再统一消费，避免旧号验证码被单独消耗；
        // 旧号验证兼容 Bind/ChangeOld 两种用途，新号验证兼容 Bind/ChangeNew 两种用途。
        if (!ownerVerifiedBySocial)
            await PeekValidateWithFallbackAsync(tenantId, user.PhoneNumber!, oldCode, SmsPurpose.ChangeOld, SmsPurpose.Bind, cancellationToken);
        await PeekValidateWithFallbackAsync(tenantId, normalizedNew, newCode, SmsPurpose.ChangeNew, SmsPurpose.Bind, cancellationToken);
        if (!ownerVerifiedBySocial)
            await ConsumeWithFallbackAsync(tenantId, user.PhoneNumber!, oldCode, SmsPurpose.ChangeOld, SmsPurpose.Bind, cancellationToken);
        await ConsumeWithFallbackAsync(tenantId, normalizedNew, newCode, SmsPurpose.ChangeNew, SmsPurpose.Bind, cancellationToken);

        user.PhoneNumber = normalizedNew;
        user.PhoneNumberConfirmed = true;
        user.UpdatedAt = DateTime.UtcNow;
        await SaveUserOrThrowAsync(user);
        await _userManager.UpdateSecurityStampAsync(user);
        await _auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "account.phone.change", "user", user.Id.ToString(), $"换绑手机号 {MaskPhone(user.PhoneNumber)}");
        await _eventPublisher.PublishAsync(AccountEventType.PhoneChanged, tenantId, user.Id, null, null, cancellationToken);
        _logger.LogInformation("换绑手机号成功: TenantId={TenantId}, UserId={UserId}", tenantId, userId);
        return new PhoneOperationResult { Success = true, ResultType = "changed", PhoneNumber = normalizedNew, SessionsRevoked = true };
    }

    /// <inheritdoc />
    public async Task<SocialBindResult> BindSocialAsync(Guid tenantId, Guid userId, string scenarioKey, string code, CancellationToken cancellationToken = default)
    {
        var currentUser = await GetActiveUserAsync(tenantId, userId, cancellationToken);
        var metadata = _providerRegistry.Find(scenarioKey);
        if (metadata is null || metadata.ProviderKey == "phone")
            throw new AuthOperationException("PROVIDER_NOT_FOUND", "未知的第三方登录场景。", 404);

        var externalIdentity = await _externalAuthService.ExchangeCodeAsync(tenantId, metadata.ScenarioKey, code, cancellationToken);
        var login = await _directory.FindUserByLoginAsync(tenantId, metadata.ScenarioKey, externalIdentity.ProviderKey, cancellationToken);
        if (login is not null && login.Id == currentUser.Id)
        {
            return new SocialBindResult
            {
                Success = true,
                ScenarioKey = metadata.ScenarioKey,
                Merged = false,
                Message = "该第三方身份已绑定当前账号。"
            };
        }

        if (login is not null)
        {
            if (login.TenantId != tenantId || !await IsAbsorbableEmptyAccountAsync(login) || string.IsNullOrWhiteSpace(currentUser.PhoneNumber))
                throw new AuthOperationException("SOCIAL_BOUND_TO_OTHER_ACCOUNT", "该第三方身份已绑定其他账号，无法合并。", 409);

            var existingLogin = (await _userManager.GetLoginsAsync(login))
                .FirstOrDefault(x => x.LoginProvider == metadata.ScenarioKey && x.ProviderKey == externalIdentity.ProviderKey);
            if (existingLogin is null)
                throw new AuthOperationException("SOCIAL_BOUND_TO_OTHER_ACCOUNT", "第三方登录绑定信息异常。", 409);

            var removeResult = await _userManager.RemoveLoginAsync(login, existingLogin.LoginProvider, existingLogin.ProviderKey);
            EnsureIdentitySuccess(removeResult, "转移第三方登录失败。");
            var addResult = await _userManager.AddLoginAsync(currentUser, new UserLoginInfo(existingLogin.LoginProvider, existingLogin.ProviderKey, existingLogin.ProviderDisplayName));
            EnsureIdentitySuccess(addResult, "绑定第三方登录失败。");

            login.MarkAsMerged(currentUser.Id);
            await SaveUserOrThrowAsync(login);
            await _userManager.UpdateSecurityStampAsync(login);
            await _auditLogService.WriteAsync(tenantId, currentUser.Id, currentUser.UserName, "account.social.merge", "user", login.Id.ToString(), $"吸收空号合并，场景 {metadata.ScenarioKey}");
            await _eventPublisher.PublishAsync(AccountEventType.SocialMerged, tenantId, currentUser.Id, login.Id, metadata.ScenarioKey, cancellationToken);
            _logger.LogInformation("吸收空号成功: TenantId={TenantId}, Source={Source}, Target={Target}, Scenario={Scenario}",
                tenantId, login.Id, currentUser.Id, metadata.ScenarioKey);
            return new SocialBindResult
            {
                Success = true,
                ScenarioKey = metadata.ScenarioKey,
                Merged = true,
                MergedAuthUserId = login.Id,
                Message = "已绑定第三方身份并合并原空号账号。"
            };
        }

        var addNewResult = await _userManager.AddLoginAsync(currentUser, new UserLoginInfo(
            metadata.ScenarioKey,
            externalIdentity.ProviderKey,
            externalIdentity.DisplayName ?? metadata.ScenarioDisplayName));
        EnsureIdentitySuccess(addNewResult, "绑定第三方登录失败。");
        await _auditLogService.WriteAsync(tenantId, currentUser.Id, currentUser.UserName, "account.social.bind", "user", currentUser.Id.ToString(), $"绑定第三方身份 {metadata.ScenarioKey}");
        await _eventPublisher.PublishAsync(AccountEventType.SocialBound, tenantId, currentUser.Id, null, metadata.ScenarioKey, cancellationToken);
        _logger.LogInformation("绑定第三方身份成功: TenantId={TenantId}, UserId={UserId}, Scenario={Scenario}",
            tenantId, currentUser.Id, metadata.ScenarioKey);
        return new SocialBindResult
        {
            Success = true,
            ScenarioKey = metadata.ScenarioKey,
            Merged = false,
            Message = "第三方身份绑定成功。"
        };
    }

    /// <inheritdoc />
    public async Task UnbindSocialAsync(Guid tenantId, Guid userId, string scenarioKey, CancellationToken cancellationToken = default)
    {
        var user = await GetActiveUserAsync(tenantId, userId, cancellationToken);
        var metadata = _providerRegistry.Find(scenarioKey);
        if (metadata is null || metadata.ProviderKey == "phone")
            throw new AuthOperationException("PROVIDER_NOT_FOUND", "未知的第三方登录场景。", 404);

        var logins = (await _userManager.GetLoginsAsync(user)).ToList();
        var targetLogin = logins.FirstOrDefault(x => string.Equals(x.LoginProvider, metadata.ScenarioKey, StringComparison.OrdinalIgnoreCase));
        if (targetLogin is null)
            throw new AuthOperationException("SOCIAL_NOT_BOUND", "当前账号未绑定该第三方身份。", 404);

        var remainingSocial = logins.Count(x => !x.LoginProvider.EndsWith("-union", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(x.LoginProvider, metadata.ScenarioKey, StringComparison.OrdinalIgnoreCase));
        var hasPassword = await _userManager.HasPasswordAsync(user);
        if (string.IsNullOrWhiteSpace(user.PhoneNumber) && !hasPassword && remainingSocial == 0)
            throw new AuthOperationException("LAST_CREDENTIAL", "至少需要保留一种可登录凭据，不能解绑最后一个登录方式。", 409);

        var removeResult = await _userManager.RemoveLoginAsync(user, targetLogin.LoginProvider, targetLogin.ProviderKey);
        EnsureIdentitySuccess(removeResult, "解绑第三方登录失败。");

        // 同时清理该场景对应的 union 辅助绑定，避免残留孤立外部标识。
        var unionProvider = metadata.ScenarioKey + "-union";
        var unionLogin = logins.FirstOrDefault(x => string.Equals(x.LoginProvider, unionProvider, StringComparison.OrdinalIgnoreCase));
        if (unionLogin is not null)
            await _userManager.RemoveLoginAsync(user, unionLogin.LoginProvider, unionLogin.ProviderKey);

        await _userManager.UpdateSecurityStampAsync(user);
        await _auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "account.social.unbind", "user", user.Id.ToString(), $"解绑第三方身份 {metadata.ScenarioKey}");
        await _eventPublisher.PublishAsync(AccountEventType.SocialUnbound, tenantId, user.Id, null, metadata.ScenarioKey, cancellationToken);
        _logger.LogInformation("解绑第三方身份成功: TenantId={TenantId}, UserId={UserId}, Scenario={Scenario}",
            tenantId, user.Id, metadata.ScenarioKey);
    }

    /// <inheritdoc />
    public async Task<AccountLoginsResult> GetLoginsAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await GetActiveUserAsync(tenantId, userId, cancellationToken);
        var logins = await _userManager.GetLoginsAsync(user);
        var result = new List<AccountLoginInfo>();
        if (!string.IsNullOrWhiteSpace(user.PhoneNumber))
        {
            result.Add(new AccountLoginInfo { Provider = "phone", DisplayName = "手机号" });
        }

        foreach (var login in logins.Where(x => !x.LoginProvider.EndsWith("-union", StringComparison.OrdinalIgnoreCase)))
        {
            var metadata = _providerRegistry.Find(login.LoginProvider);
            result.Add(new AccountLoginInfo
            {
                Provider = login.LoginProvider,
                DisplayName = metadata?.ScenarioDisplayName ?? login.ProviderDisplayName ?? login.LoginProvider
            });
        }

        return new AccountLoginsResult { PhoneNumber = user.PhoneNumber, Logins = result };
    }

    /// <summary>查询当前租户内启用且未合并的用户。</summary>
    private async Task<ApplicationUser> GetActiveUserAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken)
    {
        var user = await _directory.FindUserByIdAsync(userId, cancellationToken);
        if (user is null || user.TenantId != tenantId)
            throw new AuthOperationException("USER_NOT_FOUND", "用户不存在。", 404);
        if (user.IsMerged)
            throw new AuthOperationException("ACCOUNT_MERGED", "账号已合并，无法继续使用。", 401);
        if (!user.IsEnabled)
            throw new AuthOperationException("ACCOUNT_DISABLED", "账号已被禁用。", 403);
        return user;
    }

    /// <summary>判断账号是否为可被吸收的空社交账号（无手机号、无密码、社交渠道建号、启用且未合并）。</summary>
    private async Task<bool> IsAbsorbableEmptyAccountAsync(ApplicationUser user)
    {
        if (user.IsMerged || !user.IsEnabled || !string.IsNullOrWhiteSpace(user.PhoneNumber))
            return false;
        var userName = user.UserName ?? string.Empty;
        var isSocialPrefix = userName.StartsWith("wx_", StringComparison.OrdinalIgnoreCase)
            || userName.StartsWith("dy_", StringComparison.OrdinalIgnoreCase)
            || userName.StartsWith("al_", StringComparison.OrdinalIgnoreCase)
            || userName.StartsWith("soc_", StringComparison.OrdinalIgnoreCase);
        if (!isSocialPrefix)
            return false;
        return !await _userManager.HasPasswordAsync(user);
    }

    /// <summary>保存用户并检查 Identity 结果。</summary>
    private async Task SaveUserOrThrowAsync(ApplicationUser user)
    {
        var result = await _userManager.UpdateAsync(user);
        EnsureIdentitySuccess(result, "保存账号信息失败。");
    }

    /// <summary>按主用途校验验证码，失败时再尝试兼容用途（仅 peek 不消费）。</summary>
    private async Task PeekValidateWithFallbackAsync(Guid tenantId, string phoneNumber, string code, SmsPurpose primaryPurpose, SmsPurpose fallbackPurpose, CancellationToken cancellationToken)
    {
        try
        {
            await _smsCodeService.PeekValidateAsync(tenantId, phoneNumber, primaryPurpose, code, cancellationToken);
        }
        catch (AuthOperationException)
        {
            await _smsCodeService.PeekValidateAsync(tenantId, phoneNumber, fallbackPurpose, code, cancellationToken);
        }
    }

    /// <summary>按主用途消费验证码，失败时再尝试兼容用途。</summary>
    private async Task ConsumeWithFallbackAsync(Guid tenantId, string phoneNumber, string code, SmsPurpose primaryPurpose, SmsPurpose fallbackPurpose, CancellationToken cancellationToken)
    {
        try
        {
            await _smsCodeService.ValidateAndConsumeAsync(tenantId, phoneNumber, primaryPurpose, code, cancellationToken);
        }
        catch (AuthOperationException)
        {
            await _smsCodeService.ValidateAndConsumeAsync(tenantId, phoneNumber, fallbackPurpose, code, cancellationToken);
        }
    }

    /// <summary>手机号脱敏，避免审计日志记录完整手机号。</summary>
    private static string MaskPhone(string phoneNumber)
    {
        if (string.IsNullOrWhiteSpace(phoneNumber) || phoneNumber.Length <= 4)
            return "****";
        return "****" + phoneNumber[^4..];
    }

    /// <summary>检查 IdentityResult，失败时抛出认证业务异常。</summary>
    private static void EnsureIdentitySuccess(IdentityResult result, string message)
    {
        if (result.Succeeded)
            return;
        var detail = string.Join("；", result.Errors.Select(x => x.Description));
        throw new AuthOperationException("IDENTITY_ERROR", $"{message} {detail}", 400);
    }
}
