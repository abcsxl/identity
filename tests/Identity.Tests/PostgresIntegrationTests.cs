using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace Identity.Tests;

/// <summary>
/// PostgreSQL 集成测试：设置环境变量 IDENTITY_TEST_DB 为连接串后运行，未设置时直接返回（CI 无数据库）。
/// 数据写入使用事务并回滚，不污染目标库。
/// </summary>
public class PostgresIntegrationTests
{
    private static string? ConnectionString => Environment.GetEnvironmentVariable("IDENTITY_TEST_DB");

    private static DbContextOptions<IdentityDbContext> Options() => new DbContextOptionsBuilder<IdentityDbContext>()
        .UseNpgsql(ConnectionString!, npgsql => npgsql.MigrationsAssembly(typeof(IdentityDbContext).Assembly.FullName))
        .Options;

    private static async Task<IdentityDbContext> OpenAsync()
    {
        var db = new IdentityDbContext(Options());
        await db.Database.MigrateAsync();
        return db;
    }

    /// <summary>数据库迁移应与模型一致。</summary>
    [Fact]
    public async Task MigrationsAreUpToDate()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            return;
        await using var db = await OpenAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
    }

    /// <summary>用户名只在租户内唯一：跨租户同名允许，同租户重复被唯一索引拒绝。</summary>
    [Fact]
    public async Task UserNameIsUniqueWithinTenantOnly()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            return;
        var suffix = Guid.NewGuid().ToString("N")[..8];
        await using var db = await OpenAsync();
        await using var transaction = await db.Database.BeginTransactionAsync();

        var tenantA = Tenant.Create($"it-a-{suffix}", "IT A");
        var tenantB = Tenant.Create($"it-b-{suffix}", "IT B");
        db.Tenants.AddRange(tenantA, tenantB);

        var userA = ApplicationUser.Create(tenantA.Id, "admin");
        userA.NormalizedUserName = "ADMIN";
        var userB = ApplicationUser.Create(tenantB.Id, "admin");
        userB.NormalizedUserName = "ADMIN";
        db.Users.AddRange(userA, userB);
        await db.SaveChangesAsync();

        var duplicate = ApplicationUser.Create(tenantA.Id, "admin-dup");
        duplicate.NormalizedUserName = "ADMIN";
        db.Users.Add(duplicate);
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());

        await transaction.RollbackAsync();
    }
}
