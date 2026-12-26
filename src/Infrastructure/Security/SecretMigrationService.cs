using abcsxl.identity.Application.Auth.Providers;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace abcsxl.identity.Infrastructure.Security;

/// <summary>
/// Secret 存量密文迁移服务：按主键游标分批扫描租户 Provider Secret 与租户私钥密文，幂等跳过已符合当前配置的行。
/// </summary>
public sealed class SecretMigrationService : ISecretMigrationService
{
    private readonly IdentityDbContext _dbContext;
    private readonly ISecretProtector _protector;
    private readonly ILogger<SecretMigrationService> _logger;

    /// <summary>构造函数。</summary>
    public SecretMigrationService(IdentityDbContext dbContext, ISecretProtector protector, ILogger<SecretMigrationService> logger)
    {
        _dbContext = dbContext;
        _protector = protector;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<SecretMigrationReport> MigrateAsync(SecretMigrationMode mode, int batchSize = 100, CancellationToken cancellationToken = default)
    {
        if (batchSize < 1 || batchSize > 1000)
            throw new ArgumentOutOfRangeException(nameof(batchSize), "batchSize 必须在 1 到 1000 之间。");

        var scanned = 0;
        var migrated = 0;
        var skipped = 0;
        var failed = 0;
        var errors = new List<string>();
        var active = _protector.ActiveEnvelope;

        Guid lastProviderId = Guid.Empty;
        while (true)
        {
            var rows = await _dbContext.TenantProviderConfigs
                .Where(x => x.Id.CompareTo(lastProviderId) > 0 && x.SecretConfigCiphertext != null && x.SecretConfigCiphertext != "")
                .OrderBy(x => x.Id)
                .Take(batchSize)
                .ToListAsync(cancellationToken);
            if (rows.Count == 0)
                break;

            foreach (var row in rows)
            {
                lastProviderId = row.Id;
                scanned++;
                var ciphertext = row.SecretConfigCiphertext!;
                try
                {
                    if (IsCurrent(ciphertext, mode, active))
                    {
                        skipped++;
                        continue;
                    }
                    var next = Transform(ciphertext, mode);
                    row.UpdateSecretCiphertext(next);
                    migrated++;
                }
                catch (Exception ex) when (ex is InvalidOperationException or FormatException or ArgumentException or System.Security.Cryptography.CryptographicException)
                {
                    failed++;
                    errors.Add($"TenantProviderConfig {row.Id}: {ex.Message}");
                    _logger.LogWarning("Provider Secret 迁移失败: Id={Id}, Mode={Mode}, Error={Error}", row.Id, mode, ex.Message);
                }
            }
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        Guid lastKeyId = Guid.Empty;
        while (true)
        {
            var rows = await _dbContext.TenantKeys
                .Where(x => x.Id.CompareTo(lastKeyId) > 0 && x.PrivateKeyEncrypted != "")
                .OrderBy(x => x.Id)
                .Take(batchSize)
                .ToListAsync(cancellationToken);
            if (rows.Count == 0)
                break;

            foreach (var row in rows)
            {
                lastKeyId = row.Id;
                scanned++;
                var ciphertext = row.PrivateKeyEncrypted;
                try
                {
                    if (IsCurrent(ciphertext, mode, active))
                    {
                        skipped++;
                        continue;
                    }
                    var next = Transform(ciphertext, mode);
                    row.UpdatePrivateKeyEncrypted(next);
                    migrated++;
                }
                catch (Exception ex) when (ex is InvalidOperationException or FormatException or ArgumentException or System.Security.Cryptography.CryptographicException)
                {
                    failed++;
                    errors.Add($"TenantKey {row.Id}: {ex.Message}");
                    _logger.LogWarning("租户私钥密文迁移失败: Id={Id}, Mode={Mode}, Error={Error}", row.Id, mode, ex.Message);
                }
            }
            await _dbContext.SaveChangesAsync(cancellationToken);
        }

        return new SecretMigrationReport(mode, scanned, migrated, skipped, failed, errors);
    }

    /// <summary>判断密文是否已是当前配置形态：Rewrap 要求 kid 与包裹算法一致，Reencrypt 还要求数据算法一致。</summary>
    private bool IsCurrent(string ciphertext, SecretMigrationMode mode, SecretEnvelopeInfo active)
    {
        var info = _protector.Inspect(ciphertext);
        if (info.IsLegacy)
            return false;
        if (!string.Equals(info.Kid, active.Kid, StringComparison.Ordinal))
            return false;
        if (!string.Equals(info.WrapAlgorithm, active.WrapAlgorithm, StringComparison.OrdinalIgnoreCase))
            return false;
        return mode == SecretMigrationMode.Rewrap
            || string.Equals(info.DataAlgorithm, active.DataAlgorithm, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>按模式执行重包或重加密。</summary>
    private string Transform(string ciphertext, SecretMigrationMode mode)
        => mode == SecretMigrationMode.Rewrap ? _protector.Rewrap(ciphertext) : _protector.Reencrypt(ciphertext);
}

