using System.Security.Cryptography;
using System.Text;
using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Phone;
using abcsxl.identity.Application.Auth.Sms;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Domain.Enums;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace abcsxl.identity.Infrastructure.Accounts;

/// <summary>
/// 短信验证码服务实现：频控、HMAC 哈希存储、尝试次数限制、消费与只校验不消费。
/// </summary>
public sealed class SmsCodeService : ISmsCodeService
{
    private readonly IdentityDbContext _dbContext;
    private readonly ISmsSender _smsSender;
    private readonly IPhoneNumberNormalizer _phoneNormalizer;
    private readonly ITenantSettingsService _settingsService;
    private readonly SmsOptions _options;
    private readonly byte[] _hashKey;
    private readonly ILogger<SmsCodeService> _logger;

    /// <summary>构造函数。</summary>
    public SmsCodeService(
        IdentityDbContext dbContext,
        ISmsSender smsSender,
        IPhoneNumberNormalizer phoneNormalizer,
        ITenantSettingsService settingsService,
        IOptions<SmsOptions> options,
        IConfiguration configuration,
        ILogger<SmsCodeService> logger)
    {
        _dbContext = dbContext;
        _smsSender = smsSender;
        _phoneNormalizer = phoneNormalizer;
        _settingsService = settingsService;
        _options = options.Value;
        _logger = logger;

        var masterKey = configuration["Security:MasterKey"];
        if (string.IsNullOrWhiteSpace(masterKey))
            throw new InvalidOperationException("缺少配置 Security:MasterKey，无法初始化短信验证码摘要密钥。");
        _hashKey = SHA256.HashData(Encoding.UTF8.GetBytes("sms-code:" + masterKey));
    }

    /// <inheritdoc />
    public async Task<int> SendCodeAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, CancellationToken cancellationToken = default)
    {
        var tenantExists = await _dbContext.Tenants.AnyAsync(x => x.Id == tenantId && x.IsEnabled, cancellationToken);
        if (!tenantExists)
            throw new AuthOperationException("TENANT_NOT_FOUND", "租户不存在或已停用。", 404);

        var normalizedPhone = _phoneNormalizer.Normalize(phoneNumber);
        var now = DateTime.UtcNow;
        var smsSettings = await _settingsService.GetNamespaceAsync(tenantId, "sms", cancellationToken);
        var sendIntervalSeconds = GetIntSetting(smsSettings, "sendIntervalSeconds", _options.SendIntervalSeconds);
        var dailyLimit = GetIntSetting(smsSettings, "dailyLimit", _options.DailyLimit);

        var lastSentAt = await _dbContext.SmsCodes
            .Where(x => x.TenantId == tenantId && x.PhoneNumber == normalizedPhone && x.Purpose == purpose)
            .OrderByDescending(x => x.CreatedAt)
            .Select(x => x.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);
        if (lastSentAt != default && (now - lastSentAt).TotalSeconds < sendIntervalSeconds)
            throw new AuthOperationException("SMS_RATE_LIMITED", "发送过于频繁，请稍后再试。", 429);

        var dayStart = now.Date;
        var dailyCount = await _dbContext.SmsCodes.CountAsync(
            x => x.TenantId == tenantId && x.PhoneNumber == normalizedPhone && x.CreatedAt >= dayStart,
            cancellationToken);
        if (dailyCount >= dailyLimit)
            throw new AuthOperationException("SMS_RATE_LIMITED", "发送过于频繁或今日次数已达上限，请稍后再试。", 429);

        var code = _options.DevMode
            ? _options.DevFixedCode
            : RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");
        var expiresAt = now.AddSeconds(_options.CodeExpirySeconds);
        var entity = SmsCode.Create(
            tenantId,
            normalizedPhone,
            purpose,
            ComputeHash(tenantId, normalizedPhone, purpose, code),
            _options.MaxAttempts,
            expiresAt);
        _dbContext.SmsCodes.Add(entity);
        await _dbContext.SaveChangesAsync(cancellationToken);

        await _smsSender.SendAsync(tenantId, normalizedPhone, code, purpose, cancellationToken);
        _logger.LogInformation("验证码已发送: TenantId={TenantId}, Purpose={Purpose}", tenantId, purpose);
        return _options.CodeExpirySeconds;
    }

    /// <inheritdoc />
    public async Task ValidateAndConsumeAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code, CancellationToken cancellationToken = default)
    {
        var entity = await FindLatestCodeAsync(tenantId, phoneNumber, purpose, cancellationToken);
        var normalizedPhone = _phoneNormalizer.Normalize(phoneNumber);
        if (!IsCodeMatch(tenantId, normalizedPhone, purpose, code, entity.CodeHash))
        {
            entity.RecordFailedAttempt();
            await _dbContext.SaveChangesAsync(cancellationToken);
            throw new AuthOperationException("SMS_INVALID", "验证码无效或已过期。");
        }

        entity.MarkUsed();
        await _dbContext.SaveChangesAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async Task PeekValidateAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code, CancellationToken cancellationToken = default)
    {
        var entity = await FindLatestCodeAsync(tenantId, phoneNumber, purpose, cancellationToken);
        var normalizedPhone = _phoneNormalizer.Normalize(phoneNumber);
        if (!IsCodeMatch(tenantId, normalizedPhone, purpose, code, entity.CodeHash))
        {
            entity.RecordFailedAttempt();
            await _dbContext.SaveChangesAsync(cancellationToken);
            throw new AuthOperationException("SMS_INVALID", "验证码无效或已过期。");
        }
    }

    /// <summary>查找当前租户手机号用途下最新且仍有效的验证码记录。</summary>
    private async Task<SmsCode> FindLatestCodeAsync(Guid tenantId, string phoneNumber, SmsPurpose purpose, CancellationToken cancellationToken)
    {
        var normalizedPhone = _phoneNormalizer.Normalize(phoneNumber);
        var now = DateTime.UtcNow;
        var entity = await _dbContext.SmsCodes
            .Where(x => x.TenantId == tenantId && x.PhoneNumber == normalizedPhone && x.Purpose == purpose)
            .OrderByDescending(x => x.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);
        if (entity is null || !entity.IsValid(now))
            throw new AuthOperationException("SMS_INVALID", "验证码无效或已过期。");
        return entity;
    }

    /// <summary>从租户配置字典读取整数值，失败回退默认值。</summary>
    private static int GetIntSetting(IReadOnlyDictionary<string, string> settings, string key, int fallback)
    {
        return settings.TryGetValue(key, out var raw) && int.TryParse(raw, out var value) ? value : fallback;
    }

    /// <summary>计算验证码 HMAC 摘要。</summary>
    private string ComputeHash(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code)
    {
        var input = Encoding.UTF8.GetBytes($"{tenantId:N}|{phoneNumber}|{(int)purpose}|{code}");
        var hash = HMACSHA256.HashData(_hashKey, input);
        return Convert.ToBase64String(hash);
    }

    /// <summary>常量时间比较验证码摘要。</summary>
    private bool IsCodeMatch(Guid tenantId, string phoneNumber, SmsPurpose purpose, string code, string expectedHash)
    {
        if (string.IsNullOrWhiteSpace(code))
            return false;
        var actual = Encoding.UTF8.GetBytes(ComputeHash(tenantId, phoneNumber, purpose, code.Trim()));
        var expected = Encoding.UTF8.GetBytes(expectedHash);
        return actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
