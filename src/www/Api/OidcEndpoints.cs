using System.Security.Claims;
using abcsxl.identity.Application.Abstractions;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Logout;
using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Clients;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Application.Auth.Roles;
using abcsxl.identity.Application.Auth.Scopes;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace abcsxl.identity.www.Api;

/// <summary>
/// OIDC/OAuth2 协议端点（Minimal API）：授权、令牌（含 password/sms/social 自定义 grant）、UserInfo、结束会话。
/// </summary>
public static class OidcEndpoints
{
    /// <summary>注册 OIDC 端点路由。</summary>
    public static RouteGroupBuilder MapOidcEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/connect/authorize", AuthorizeAsync);
        group.MapPost("/connect/token", ExchangeTokenAsync);
        group.MapGet("/connect/userinfo", UserInfoAsync);
        group.MapPost("/connect/userinfo", UserInfoAsync);
        group.MapGet("/connect/logout", LogoutAsync);
        group.MapPost("/connect/logout", LogoutAsync);
        return group;
    }

    /// <summary>授权端点：校验客户端租户与登录态，签发授权码。</summary>
    private static async Task<IResult> AuthorizeAsync(
        HttpContext httpContext,
        IIdentityDirectory directory,
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        IClientPolicyService clientPolicyService,
        ITenantSettingsService settingsService)
    {
        var request = httpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("无法读取 OpenID Connect 请求。");

        if (string.IsNullOrEmpty(request.ClientId))
            return Results.BadRequest("缺少 client_id。");

        var tenantId = await directory.FindTenantIdByClientIdAsync(request.ClientId, httpContext.RequestAborted);
        if (!tenantId.HasValue)
            return Results.BadRequest("无效的 client_id。");

        var authResult = await httpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (!authResult.Succeeded || authResult.Principal is null)
        {
            var returnUrl = httpContext.Request.PathBase + httpContext.Request.Path + httpContext.Request.QueryString;
            // 改动说明：登录页地址必须保留租户 PathBase，避免在根路径登录写入错误作用域的会话 Cookie。
            return Results.Redirect($"{httpContext.Request.PathBase}/Account/Login?returnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        var userIdText = authResult.Principal.FindFirstValue(ClaimTypes.NameIdentifier);
        if (!Guid.TryParse(userIdText, out var userId))
            return ForbidAccessDenied("当前会话无效。");

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.IsMerged || user.TenantId != tenantId.Value)
            return ForbidAccessDenied("账号不可用或租户不匹配。");

        try
        {
            await clientPolicyService.EnsureUserLoginAllowedAsync(tenantId.Value, request.ClientId, user, httpContext.RequestAborted);
            await EnsurePasswordChangeNotRequiredAsync(user, settingsService, tenantId.Value, httpContext.RequestAborted);
        }
        catch (AuthOperationException ex)
        {
            return ForbidAccessDenied(ex.Message);
        }

        var principal = await signInManager.CreateUserPrincipalAsync(user);
        var identity = principal.Identities.First();

        var existingSubject = identity.FindFirst(Claims.Subject);
        if (existingSubject is not null)
            identity.RemoveClaim(existingSubject);
        identity.SetClaim(Claims.Subject, user.Id.ToString());
        identity.SetClaim("tenant_id", user.TenantId.ToString());
        identity.SetClaim(Claims.Name, user.DisplayName ?? user.UserName ?? string.Empty);
        identity.SetClaim(Claims.PreferredUsername, user.UserName ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(user.Email))
            identity.SetClaim(Claims.Email, user.Email);
        if (!string.IsNullOrWhiteSpace(user.PhoneNumber))
            identity.SetClaim("phone_number", user.PhoneNumber);
        if (!string.IsNullOrWhiteSpace(user.SecurityStamp))
            identity.SetClaim("sec_stamp", user.SecurityStamp);

        var scopes = request.GetScopes().ToList();
        identity.SetScopes(scopes);
        identity.SetDestinations(GetDestinations);

        return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>令牌端点：处理授权码兑换、刷新令牌与 unified auth 适配后的自定义 grant。</summary>
    private static async Task<IResult> ExchangeTokenAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ISmsCodeService smsCodeService,
        IPhoneNumberNormalizer phoneNormalizer,
        IExternalAuthService externalAuthService,
        IProviderScenarioRegistry providerRegistry,
        ITenantSettingsService settingsService,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        IEnumerable<IClaimExtension> claimExtensions,
        IClientPolicyService clientPolicyService,
        IScopeManagementService scopeManagementService,
        IRoleManagementService roleManagementService)
    {
        var request = httpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("无法读取 OpenID Connect 令牌请求。");
        var ipAddress = httpContext.Connection.RemoteIpAddress?.ToString();
        var deviceId = GetRequestDeviceId(httpContext, request);

        if (request.IsClientCredentialsGrantType())
            return await HandleClientCredentialsGrantAsync(request, directory, settingsService, clientPolicyService, scopeManagementService, httpContext.RequestAborted);

        if (request.IsPasswordGrantType())
            return await HandlePasswordGrantAsync(request, userManager, directory, phoneNormalizer, settingsService, auditLogService, eventPublisher, claimExtensions, scopeManagementService, roleManagementService, clientPolicyService, deviceId, ipAddress, httpContext.RequestAborted);

        if (request.GrantType == "sms")
            return await HandleSmsGrantAsync(request, userManager, directory, smsCodeService, phoneNormalizer, settingsService, auditLogService, eventPublisher, claimExtensions, scopeManagementService, roleManagementService, clientPolicyService, deviceId, ipAddress, httpContext.RequestAborted);

        if (request.GrantType == "social")
            return await HandleSocialGrantAsync(request, userManager, directory, externalAuthService, providerRegistry, settingsService, auditLogService, eventPublisher, claimExtensions, scopeManagementService, roleManagementService, clientPolicyService, deviceId, ipAddress, httpContext.RequestAborted);

        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            return Results.Json(new { error = "UNSUPPORTED_GRANT_TYPE", error_description = "不支持的授权类型。" }, statusCode: StatusCodes.Status400BadRequest);

        var result = await httpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Principal is null)
            return ForbidServer(Errors.InvalidGrant, "授权码或刷新令牌无效。");

        var subject = result.Principal.FindFirstValue(Claims.Subject);
        if (!Guid.TryParse(subject, out var userId))
            return ForbidServer(Errors.InvalidGrant, "令牌主体无效。");

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.IsMerged)
            return ForbidServer(Errors.InvalidGrant, "账号不可用。");

        try
        {
            await clientPolicyService.EnsureUserLoginAllowedAsync(user.TenantId, request.ClientId ?? string.Empty, user, httpContext.RequestAborted);
            await EnsurePasswordChangeNotRequiredAsync(user, settingsService, user.TenantId, httpContext.RequestAborted);
        }
        catch (AuthOperationException ex)
        {
            return ForbidServer(Errors.InvalidGrant, ex.Message);
        }

        var effectiveDeviceId = deviceId;
        if (request.IsRefreshTokenGrantType())
        {
            var originalStamp = result.Principal.FindFirstValue("sec_stamp");
            if (!string.IsNullOrEmpty(originalStamp) && !string.Equals(originalStamp, user.SecurityStamp, StringComparison.Ordinal))
                return ForbidServer(Errors.InvalidGrant, "登录状态已失效，请重新登录。");

            var originalDeviceId = result.Principal.FindFirstValue("device_id");
            var sessionSettings = await settingsService.GetNamespaceAsync(user.TenantId, "session", httpContext.RequestAborted);
            if (GetBoolSetting(sessionSettings, "bindDeviceId", true) && !string.IsNullOrEmpty(originalDeviceId))
            {
                if (!string.Equals(originalDeviceId, deviceId, StringComparison.Ordinal))
                    return ForbidServer(Errors.InvalidGrant, "设备信息不匹配，请重新登录。");
                effectiveDeviceId = originalDeviceId;
            }
        }

        var scopes = request.GetScopes().ToList();
        if (scopes.Count == 0)
            scopes = result.Principal.GetScopes().ToList();

        var identity = await BuildTokenIdentityAsync(user, scopes, settingsService, claimExtensions, scopeManagementService, roleManagementService, user.TenantId, effectiveDeviceId);
        return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>处理客户端凭证授权：仅 Service 渠道客户端允许，签发无用户主体的服务令牌。</summary>
    private static async Task<IResult> HandleClientCredentialsGrantAsync(
        OpenIddictRequest request,
        IIdentityDirectory directory,
        ITenantSettingsService settingsService,
        IClientPolicyService clientPolicyService,
        IScopeManagementService scopeManagementService,
        CancellationToken cancellationToken)
    {
        try
        {
            var tenantId = await ResolveTenantIdAsync(request, directory, cancellationToken);
            await clientPolicyService.EnsureClientCredentialsAllowedAsync(tenantId, request.ClientId ?? string.Empty, cancellationToken);

            var identity = new ClaimsIdentity(
                authenticationType: "abcsxl.identity",
                nameType: Claims.Name,
                roleType: Claims.Role);
            identity.SetClaim(Claims.Subject, request.ClientId ?? string.Empty);
            identity.SetClaim("client_id", request.ClientId ?? string.Empty);
            identity.SetClaim("tenant_id", tenantId.ToString());
            identity.SetClaim(Claims.PreferredUsername, request.ClientId ?? string.Empty);

            var tokenSettings = await settingsService.GetNamespaceAsync(tenantId, "token", cancellationToken);
            identity.SetAccessTokenLifetime(TimeSpan.FromMinutes(GetIntSetting(tokenSettings, "accessTokenLifetimeMinutes", 60)));

            var scopes = request.GetScopes().ToList();
            if (scopes.Count == 0)
                scopes.AddRange(new[] { Scopes.OpenId, Scopes.Profile });
            var audiences = await scopeManagementService.GetAudiencesForScopesAsync(tenantId, scopes, cancellationToken);
            foreach (var audience in audiences)
                identity.AddClaim(new Claim(Claims.Audience, audience));
            identity.SetScopes(scopes);
            identity.SetDestinations(GetDestinations);
            return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { error = ex.Code, error_description = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>处理手机号 + 密码登录授权。</summary>
    private static async Task<IResult> HandlePasswordGrantAsync(
        OpenIddictRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IPhoneNumberNormalizer phoneNormalizer,
        ITenantSettingsService settingsService,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        IEnumerable<IClaimExtension> claimExtensions,
        IScopeManagementService scopeManagementService,
        IRoleManagementService roleManagementService,
        IClientPolicyService clientPolicyService,
        string? deviceId,
        string? ipAddress,
        CancellationToken cancellationToken)
    {
        try
        {
            var tenantId = await ResolveTenantIdAsync(request, directory, cancellationToken);
            await EnsureLoginMethodAllowedAsync(settingsService, tenantId, "password", cancellationToken);
            var phone = phoneNormalizer.Normalize(request.Username ?? string.Empty);
            var password = request.Password ?? string.Empty;
            var user = await directory.FindUserByPhoneAsync(tenantId, phone, cancellationToken);
            if (user is null)
                throw new AuthOperationException("INVALID_CREDENTIALS", "手机号或密码错误。", 401);
            EnsureLoginEligible(user);
            await clientPolicyService.EnsureUserLoginAllowedAsync(tenantId, request.ClientId ?? string.Empty, user, cancellationToken);
            if (user.LockoutEnd.HasValue && user.LockoutEnd.Value > DateTimeOffset.UtcNow)
                throw new AuthOperationException("ACCOUNT_LOCKED", "账号已锁定，请稍后重试。", 423);

            var passwordValid = await userManager.CheckPasswordAsync(user, password);
            if (!passwordValid)
            {
                var loginSettings = await settingsService.GetNamespaceAsync(tenantId, "login", cancellationToken);
                var maxAttempts = GetIntSetting(loginSettings, "maxFailedAttempts", 5);
                var lockoutMinutes = GetIntSetting(loginSettings, "lockoutMinutes", 15);
                user.AccessFailedCount++;
                if (user.AccessFailedCount >= maxAttempts)
                {
                    user.AccessFailedCount = 0;
                    user.LockoutEnd = DateTimeOffset.UtcNow.AddMinutes(lockoutMinutes);
                }
                user.UpdatedAt = DateTime.UtcNow;
                await userManager.UpdateAsync(user);
                await auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "login.password.failure", "user", user.Id.ToString(), "密码错误", ipAddress, cancellationToken);
                await eventPublisher.PublishAsync(AccountEventType.LoginFailed, tenantId, user.Id, null, "password", cancellationToken);
                throw new AuthOperationException("INVALID_CREDENTIALS", "手机号或密码错误。", 401);
            }

            await EnsurePasswordChangeNotRequiredAsync(user, settingsService, tenantId, cancellationToken);
            // 直接 grant 不做二次验证：已启用 MFA 的账号必须走浏览器登录页，避免绕过第二因素。
            if (user.TwoFactorEnabled)
                throw new AuthOperationException("MFA_REQUIRED", "该账号已启用二次验证，请通过浏览器登录页完成验证。", 400);
            user.AccessFailedCount = 0;
            user.LockoutEnd = null;
            user.LastLoginAt = DateTime.UtcNow;
            user.UpdatedAt = DateTime.UtcNow;
            await userManager.UpdateAsync(user);
            await auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "login.password.success", "user", user.Id.ToString(), null, ipAddress, cancellationToken);
            await eventPublisher.PublishAsync(AccountEventType.LoginSucceeded, tenantId, user.Id, null, "password", cancellationToken);
            var scopes = GetRequestedScopes(request);
            var identity = await BuildTokenIdentityAsync(user, scopes, settingsService, claimExtensions, scopeManagementService, roleManagementService, tenantId, deviceId);
            return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { error = ex.Code, error_description = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>处理手机号 + 短信验证码登录授权。</summary>
    private static async Task<IResult> HandleSmsGrantAsync(
        OpenIddictRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        ISmsCodeService smsCodeService,
        IPhoneNumberNormalizer phoneNormalizer,
        ITenantSettingsService settingsService,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        IEnumerable<IClaimExtension> claimExtensions,
        IScopeManagementService scopeManagementService,
        IRoleManagementService roleManagementService,
        IClientPolicyService clientPolicyService,
        string? deviceId,
        string? ipAddress,
        CancellationToken cancellationToken)
    {
        try
        {
            var tenantId = await ResolveTenantIdAsync(request, directory, cancellationToken);
            await clientPolicyService.EnsureUserLoginChannelAsync(tenantId, request.ClientId ?? string.Empty, cancellationToken);
            await EnsureLoginMethodAllowedAsync(settingsService, tenantId, "sms", cancellationToken);
            var phone = phoneNormalizer.Normalize(request.GetParameter("phone")?.ToString() ?? string.Empty);
            var code = request.GetParameter("code")?.ToString() ?? string.Empty;
            await smsCodeService.ValidateAndConsumeAsync(tenantId, phone, SmsPurpose.Login, code, cancellationToken);

            var user = await directory.FindUserByPhoneAsync(tenantId, phone, cancellationToken);
            if (user is null)
            {
                user = ApplicationUser.Create(tenantId, phone, displayName: null, email: null, phoneNumber: phone);
                user.PhoneNumberConfirmed = true;
                var createResult = await userManager.CreateAsync(user);
                EnsureIdentitySuccess(createResult, "创建手机号账号失败。");
            }
            else
            {
                EnsureLoginEligible(user);
                await clientPolicyService.EnsureUserLoginAllowedAsync(tenantId, request.ClientId ?? string.Empty, user, cancellationToken);
                await EnsurePasswordChangeNotRequiredAsync(user, settingsService, tenantId, cancellationToken);
                if (user.TwoFactorEnabled)
                    throw new AuthOperationException("MFA_REQUIRED", "该账号已启用二次验证，请通过浏览器登录页完成验证。", 400);
                if (!user.PhoneNumberConfirmed)
                {
                    user.PhoneNumberConfirmed = true;
                }
            }

            user.AccessFailedCount = 0;
            user.LockoutEnd = null;
            user.LastLoginAt = DateTime.UtcNow;
            user.UpdatedAt = DateTime.UtcNow;
            await userManager.UpdateAsync(user);
            await auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "login.sms.success", "user", user.Id.ToString(), null, ipAddress, cancellationToken);
            await eventPublisher.PublishAsync(AccountEventType.LoginSucceeded, tenantId, user.Id, null, "sms", cancellationToken);
            var scopes = GetRequestedScopes(request);
            var identity = await BuildTokenIdentityAsync(user, scopes, settingsService, claimExtensions, scopeManagementService, roleManagementService, tenantId, deviceId);
            return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }
        catch (ExternalAuthException ex)
        {
            return MapExternalAuthFailure(ex);
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { error = ex.Code, error_description = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>处理微信/抖音/支付宝等第三方登录授权。</summary>
    private static async Task<IResult> HandleSocialGrantAsync(
        OpenIddictRequest request,
        UserManager<ApplicationUser> userManager,
        IIdentityDirectory directory,
        IExternalAuthService externalAuthService,
        IProviderScenarioRegistry providerRegistry,
        ITenantSettingsService settingsService,
        IAuditLogService auditLogService,
        IAccountEventPublisher eventPublisher,
        IEnumerable<IClaimExtension> claimExtensions,
        IScopeManagementService scopeManagementService,
        IRoleManagementService roleManagementService,
        IClientPolicyService clientPolicyService,
        string? deviceId,
        string? ipAddress,
        CancellationToken cancellationToken)
    {
        try
        {
            var tenantId = await ResolveTenantIdAsync(request, directory, cancellationToken);
            await clientPolicyService.EnsureUserLoginChannelAsync(tenantId, request.ClientId ?? string.Empty, cancellationToken);
            await EnsureLoginMethodAllowedAsync(settingsService, tenantId, "social", cancellationToken);
            var scenarioKey = request.GetParameter("scenario")?.ToString() ?? string.Empty;
            var code = request.GetParameter("code")?.ToString() ?? string.Empty;
            var metadata = providerRegistry.Find(scenarioKey);
            if (metadata is null || metadata.ProviderKey == "phone")
                throw new AuthOperationException("PROVIDER_NOT_FOUND", "未知的第三方登录场景。", 404);
            if (!metadata.IsAvailable)
                throw new AuthOperationException("PROVIDER_CAPABILITY_UNSUPPORTED", "该登录场景当前版本尚未支持。");

            var externalIdentity = await externalAuthService.ExchangeCodeAsync(tenantId, metadata.ScenarioKey, code, cancellationToken);
            var user = await directory.FindUserByLoginAsync(tenantId, metadata.ScenarioKey, externalIdentity.ProviderKey, cancellationToken);
            var unionProvider = metadata.ScenarioKey + "-union";
            if (user is null && !string.IsNullOrWhiteSpace(externalIdentity.UnionId))
                user = await directory.FindUserByLoginAsync(tenantId, unionProvider, externalIdentity.UnionId, cancellationToken);

            if (user is null)
            {
                var prefix = metadata.ProviderKey switch
                {
                    "wechat" => "wx_",
                    "douyin" => "dy_",
                    "alipay" => "al_",
                    _ => "soc_"
                };
                var userName = prefix + Guid.NewGuid().ToString("N")[..12];
                user = ApplicationUser.Create(tenantId, userName, externalIdentity.DisplayName, null, null);
                var createResult = await userManager.CreateAsync(user);
                EnsureIdentitySuccess(createResult, "创建第三方账号失败。");

                var addLoginResult = await userManager.AddLoginAsync(user, new UserLoginInfo(
                    metadata.ScenarioKey,
                    externalIdentity.ProviderKey,
                    externalIdentity.DisplayName ?? metadata.ScenarioDisplayName));
                EnsureIdentitySuccess(addLoginResult, "绑定第三方登录失败。");

                if (!string.IsNullOrWhiteSpace(externalIdentity.UnionId))
                {
                    var unionOwner = await directory.FindUserByLoginAsync(tenantId, unionProvider, externalIdentity.UnionId, cancellationToken);
                    if (unionOwner is null)
                    {
                        var unionResult = await userManager.AddLoginAsync(user, new UserLoginInfo(
                            unionProvider,
                            externalIdentity.UnionId,
                            metadata.ScenarioDisplayName + " UnionId"));
                        if (!unionResult.Succeeded)
                            EnsureIdentitySuccess(unionResult, "绑定第三方 UnionId 失败。");
                    }
                }
            }
            else
            {
                EnsureLoginEligible(user);
                await clientPolicyService.EnsureUserLoginAllowedAsync(tenantId, request.ClientId ?? string.Empty, user, cancellationToken);
                await EnsurePasswordChangeNotRequiredAsync(user, settingsService, tenantId, cancellationToken);
                if (user.TwoFactorEnabled)
                    throw new AuthOperationException("MFA_REQUIRED", "该账号已启用二次验证，请通过浏览器登录页完成验证。", 400);
            }

            user.AccessFailedCount = 0;
            user.LockoutEnd = null;
            user.LastLoginAt = DateTime.UtcNow;
            user.UpdatedAt = DateTime.UtcNow;
            await userManager.UpdateAsync(user);
            await auditLogService.WriteAsync(tenantId, user.Id, user.UserName, "login.social.success", "user", user.Id.ToString(), metadata.ScenarioKey, ipAddress, cancellationToken);
            await eventPublisher.PublishAsync(AccountEventType.LoginSucceeded, tenantId, user.Id, null, metadata.ScenarioKey, cancellationToken);
            var scopes = GetRequestedScopes(request);
            var identity = await BuildTokenIdentityAsync(user, scopes, settingsService, claimExtensions, scopeManagementService, roleManagementService, tenantId, deviceId);
            return Results.SignIn(new ClaimsPrincipal(identity), null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }
        catch (ExternalAuthException ex)
        {
            return MapExternalAuthFailure(ex);
        }
        catch (AuthOperationException ex)
        {
            return Results.Json(new { error = ex.Code, error_description = ex.Message }, statusCode: ex.StatusCode);
        }
    }

    /// <summary>按客户端归属解析租户主键。</summary>
    private static async Task<Guid> ResolveTenantIdAsync(OpenIddictRequest request, IIdentityDirectory directory, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.ClientId))
            throw new AuthOperationException("INVALID_CLIENT", "缺少 client_id。", 400);
        var tenantId = await directory.FindTenantIdByClientIdAsync(request.ClientId, cancellationToken);
        if (!tenantId.HasValue)
            throw new AuthOperationException("INVALID_CLIENT", "客户端未绑定租户。", 400);
        return tenantId.Value;
    }

    /// <summary>获取请求的 scope，未指定时使用默认登录 scope。</summary>
    private static List<string> GetRequestedScopes(OpenIddictRequest request)
    {
        var scopes = request.GetScopes().ToList();
        if (scopes.Count == 0)
            scopes.AddRange(new[] { Scopes.OpenId, Scopes.Profile, Scopes.OfflineAccess });
        return scopes;
    }

    /// <summary>校验账号可用于登录。</summary>
    private static void EnsureLoginEligible(ApplicationUser user)
    {
        if (user.IsMerged)
            throw new AuthOperationException("ACCOUNT_MERGED", "账号已合并，无法继续使用。", 401);
        if (!user.IsEnabled)
            throw new AuthOperationException("ACCOUNT_DISABLED", "账号已被禁用。", 403);
    }

    /// <summary>校验租户允许的登录方式。</summary>
    private static async Task EnsureLoginMethodAllowedAsync(ITenantSettingsService settingsService, Guid tenantId, string method, CancellationToken cancellationToken)
    {
        var authSettings = await settingsService.GetNamespaceAsync(tenantId, "auth", cancellationToken);
        if (!authSettings.TryGetValue("allowedLoginMethods", out var raw))
            return;
        var allowed = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (!allowed.Contains(method, StringComparer.OrdinalIgnoreCase))
            throw new AuthOperationException("LOGIN_METHOD_NOT_ALLOWED", "当前租户未允许该登录方式。", 403);
    }

    /// <summary>构建统一令牌 ClaimsIdentity，并应用租户级令牌有效期设置。</summary>
    private static async Task<ClaimsIdentity> BuildTokenIdentityAsync(
        ApplicationUser user,
        IEnumerable<string> scopes,
        ITenantSettingsService settingsService,
        IEnumerable<IClaimExtension> claimExtensions,
        IScopeManagementService scopeManagementService,
        IRoleManagementService roleManagementService,
        Guid tenantId,
        string? deviceId)
    {
        var identity = new ClaimsIdentity(
            authenticationType: "abcsxl.identity",
            nameType: Claims.Name,
            roleType: Claims.Role);

        identity.SetClaim(Claims.Subject, user.Id.ToString());
        identity.SetClaim("tenant_id", user.TenantId.ToString());
        identity.SetClaim(Claims.Name, user.DisplayName ?? user.UserName ?? string.Empty);
        identity.SetClaim(Claims.PreferredUsername, user.UserName ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(user.Email))
            identity.SetClaim(Claims.Email, user.Email);
        if (!string.IsNullOrWhiteSpace(user.PhoneNumber))
            identity.SetClaim("phone_number", user.PhoneNumber);
        if (!string.IsNullOrWhiteSpace(user.SecurityStamp))
            identity.SetClaim("sec_stamp", user.SecurityStamp);
        if (!string.IsNullOrWhiteSpace(deviceId))
            identity.SetClaim("device_id", deviceId);

        // 业务角色按租户授权决策开关解析：普通租户开启 RBAC 后下发 tenant_ 前缀业务角色，控制台角色与未开启时不写入令牌。
        var roles = await roleManagementService.GetTokenRolesAsync(tenantId, user.Id);
        foreach (var role in roles)
            identity.AddClaim(new Claim(Claims.Role, role));

        var claimContext = new ClaimExtensionContext(tenantId, user.Id, user);
        foreach (var extension in claimExtensions)
        {
            var extraClaims = await extension.GetClaimsAsync(claimContext);
            foreach (var claim in extraClaims)
                identity.AddClaim(claim);
        }

        var scopeList = scopes.ToList();
        var audiences = await scopeManagementService.GetAudiencesForScopesAsync(tenantId, scopeList);
        foreach (var audience in audiences)
            identity.AddClaim(new Claim(Claims.Audience, audience));

        var tokenSettings = await settingsService.GetNamespaceAsync(tenantId, "token");
        var accessMinutes = GetIntSetting(tokenSettings, "accessTokenLifetimeMinutes", 60);
        var refreshDays = GetIntSetting(tokenSettings, "refreshTokenLifetimeDays", 30);
        identity.SetAccessTokenLifetime(TimeSpan.FromMinutes(accessMinutes));
        identity.SetRefreshTokenLifetime(TimeSpan.FromDays(refreshDays));

        identity.SetScopes(scopeList);
        identity.SetDestinations(GetDestinations);
        return identity;
    }

    /// <summary>从字符串配置字典读取整数，无效时回退默认值。</summary>
    private static int GetIntSetting(IReadOnlyDictionary<string, string> settings, string key, int fallback)
    {
        return settings.TryGetValue(key, out var raw) && int.TryParse(raw, out var value) ? value : fallback;
    }

    /// <summary>从字符串配置字典读取布尔值，无效时回退默认值。</summary>
    private static bool GetBoolSetting(IReadOnlyDictionary<string, string> settings, string key, bool fallback)
    {
        return settings.TryGetValue(key, out var raw) && bool.TryParse(raw, out var value) ? value : fallback;
    }

    /// <summary>读取本次请求携带的设备标识（优先 X-Device-Id 请求头，其次 device_id 参数，截断至 256 字符）。</summary>
    private static string? GetRequestDeviceId(HttpContext httpContext, OpenIddictRequest request)
    {
        var header = httpContext.Request.Headers["X-Device-Id"].FirstOrDefault();
        var value = !string.IsNullOrWhiteSpace(header)
            ? header.Trim()
            : request.GetParameter("device_id")?.ToString()?.Trim();
        if (string.IsNullOrWhiteSpace(value))
            return null;
        return value.Length > 256 ? value[..256] : value;
    }

    /// <summary>校验账号是否需要先修改初始密码（由租户设置 password.forceChangeOnFirstLogin 控制）。</summary>
    private static async Task EnsurePasswordChangeNotRequiredAsync(
        ApplicationUser user,
        ITenantSettingsService settingsService,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        if (!user.MustChangePassword)
            return;
        var passwordSettings = await settingsService.GetNamespaceAsync(tenantId, "password", cancellationToken);
        if (GetBoolSetting(passwordSettings, "forceChangeOnFirstLogin", true))
            throw new AuthOperationException("PASSWORD_CHANGE_REQUIRED", "首次登录需先修改初始密码。", 403);
    }

    /// <summary>映射外部平台错误为统一错误码响应。</summary>
    private static IResult MapExternalAuthFailure(ExternalAuthException ex)
    {
        return ex.Error switch
        {
            ExternalAuthError.NotConfigured => Results.Json(new { error = "PROVIDER_NOT_CONFIGURED", error_description = ex.Message }, statusCode: StatusCodes.Status400BadRequest),
            ExternalAuthError.InvalidConfiguration => Results.Json(new { error = "PROVIDER_INVALID_CONFIG", error_description = ex.Message }, statusCode: StatusCodes.Status400BadRequest),
            ExternalAuthError.CapabilityUnsupported => Results.Json(new { error = "PROVIDER_CAPABILITY_UNSUPPORTED", error_description = ex.Message }, statusCode: StatusCodes.Status400BadRequest),
            ExternalAuthError.ScenarioUnsupported => Results.Json(new { error = "PROVIDER_NOT_SUPPORTED", error_description = ex.Message }, statusCode: StatusCodes.Status400BadRequest),
            ExternalAuthError.InvalidCode => Results.Json(new { error = "SOCIAL_INVALID_CODE", error_description = ex.Message }, statusCode: StatusCodes.Status400BadRequest),
            _ => Results.Json(new { error = "PROVIDER_UPSTREAM_ERROR", error_description = ex.Message }, statusCode: StatusCodes.Status502BadGateway)
        };
    }

    /// <summary>检查 IdentityResult，失败时抛出认证业务异常。</summary>
    private static void EnsureIdentitySuccess(IdentityResult result, string message)
    {
        if (result.Succeeded)
            return;
        var detail = string.Join("；", result.Errors.Select(x => x.Description));
        throw new AuthOperationException("IDENTITY_ERROR", $"{message} {detail}", 400);
    }

    /// <summary>UserInfo 端点：返回已授权 scope 对应用户信息。</summary>
    private static async Task<IResult> UserInfoAsync(
        HttpContext httpContext,
        UserManager<ApplicationUser> userManager)
    {
        var result = await httpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (result.Principal is null)
            return Results.Challenge(null, new List<string> { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme });

        var subject = result.Principal.FindFirstValue(Claims.Subject);
        if (!Guid.TryParse(subject, out var userId))
            return Results.Unauthorized();

        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsEnabled || user.IsMerged)
            return Results.Unauthorized();

        var claims = new Dictionary<string, object?>
        {
            [Claims.Subject] = user.Id.ToString(),
            [Claims.PreferredUsername] = user.UserName,
            [Claims.Name] = user.DisplayName ?? user.UserName,
            ["tenant_id"] = user.TenantId.ToString()
        };

        if (result.Principal.HasScope(Scopes.Email) && !string.IsNullOrWhiteSpace(user.Email))
        {
            claims[Claims.Email] = user.Email;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }
        if (result.Principal.HasScope(Scopes.Phone) && !string.IsNullOrWhiteSpace(user.PhoneNumber))
            claims["phone_number"] = user.PhoneNumber;

        return Results.Json(claims);
    }

    /// <summary>结束会话端点：清理本服务登录 Cookie，通知客户端，并跳回注册的登出回调地址。</summary>
    private static async Task<IResult> LogoutAsync(HttpContext httpContext, IOpenIddictApplicationManager applicationManager, UserManager<ApplicationUser> userManager, ILogoutNotificationQueue logoutQueue, ILogoutNotificationService logoutNotifications)
    {
        var user = await userManager.GetUserAsync(httpContext.User);
        IReadOnlyList<string> frontchannel = Array.Empty<string>();
        if (user is not null)
        {
            logoutQueue.Enqueue(user.TenantId, user.Id);
            frontchannel = await logoutNotifications.GetFrontchannelUrisAsync(user.TenantId, user.Id, httpContext.RequestAborted);
        }
        await httpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        // 改动说明：兼容清理旧版本登录时可能落在租户路径下的会话 Cookie，防止登出后仍被自动登录。
        www.Services.IdentitySessionCookieCleaner.DeleteLegacyPathBaseCookie(httpContext);

        var request = httpContext.GetOpenIddictServerRequest();
        var postLogoutUri = request?.PostLogoutRedirectUri ?? httpContext.Request.Query["post_logout_redirect_uri"].FirstOrDefault();
        var redirect = "/Account/Login";
        if (!string.IsNullOrWhiteSpace(postLogoutUri))
        {
            var allowed = false;
            await foreach (var application in applicationManager.ListAsync(cancellationToken: httpContext.RequestAborted))
            {
                var uris = await applicationManager.GetPostLogoutRedirectUrisAsync(application, httpContext.RequestAborted);
                if (uris.Any(uri => string.Equals(uri, postLogoutUri, StringComparison.OrdinalIgnoreCase)))
                {
                    allowed = true;
                    break;
                }
            }
            if (allowed)
                redirect = postLogoutUri;
        }

        // 有前端登出地址时先渲染隐藏 iframe 通知各客户端，再跳转。
        if (frontchannel.Count > 0)
        {
            var iframes = string.Concat(frontchannel.Select(uri =>
                $"<iframe src=\"{System.Net.WebUtility.HtmlEncode(uri)}\" style=\"display:none\" title=\"logout\"></iframe>"));
            var target = System.Text.Json.JsonSerializer.Serialize(redirect);
            var html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\" /><title>Signing out...</title></head><body>"
                + iframes
                + $"<script>setTimeout(function(){{window.location.href={target};}},800);</script></body></html>";
            return Results.Content(html, "text/html", System.Text.Encoding.UTF8);
        }
        return Results.Redirect(redirect);
    }

    /// <summary>生成 OpenIddict 拒绝结果。</summary>
    private static IResult ForbidAccessDenied(string description)
    {
        return Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
            }),
            new List<string> { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme });
    }

    /// <summary>生成令牌端点错误拒绝结果。</summary>
    private static IResult ForbidServer(string error, string description)
    {
        return Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
            }),
            new List<string> { OpenIddictServerAspNetCoreDefaults.AuthenticationScheme });
    }

    /// <summary>设置声明写入目标：身份令牌与访问令牌包含基础身份声明。</summary>
    private static IEnumerable<string> GetDestinations(Claim claim)
    {
        return claim.Type switch
        {
            Claims.Audience => new[] { Destinations.AccessToken },
            Claims.Subject or Claims.Name or Claims.PreferredUsername or Claims.Email or Claims.Role or "tenant_id" or "phone_number" or "email_verified" or "sec_stamp" or "device_id" or "client_id"
                => new[] { Destinations.AccessToken, Destinations.IdentityToken },
            _ => Array.Empty<string>()
        };
    }
}
