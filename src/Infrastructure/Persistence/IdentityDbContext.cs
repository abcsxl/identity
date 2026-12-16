using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

namespace abcsxl.identity.Infrastructure.Persistence;

/// <summary>
/// 认证服务 EF Core 上下文：Identity 用户/角色、OpenIddict 客户端与令牌、租户表统一落在 PostgreSQL 的 identity schema。
/// </summary>
public class IdentityDbContext : IdentityDbContext<ApplicationUser, IdentityRole<Guid>, Guid>
{
    /// <summary>认证服务在共享 db_identity 库中使用的独立 PostgreSQL schema，避免与旧服务表冲突。</summary>
    public const string DatabaseSchema = "identity";

    /// <summary>租户表。</summary>
    public DbSet<Tenant> Tenants => Set<Tenant>();

    /// <summary>租户 Provider 场景配置表。</summary>
    public DbSet<TenantProviderConfig> TenantProviderConfigs => Set<TenantProviderConfig>();

    /// <summary>短信验证码记录表。</summary>
    public DbSet<SmsCode> SmsCodes => Set<SmsCode>();

    /// <summary>构造函数。</summary>
    public IdentityDbContext(DbContextOptions<IdentityDbContext> options) : base(options)
    {
    }

    /// <summary>配置表名、schema、索引与租户影子属性。</summary>
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.HasDefaultSchema(DatabaseSchema);

        builder.Entity<Tenant>(entity =>
        {
            entity.ToTable("Tenants");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => x.Realm).IsUnique().HasDatabaseName("IX_Tenants_Realm");
            entity.Property(x => x.Realm).HasMaxLength(100).IsRequired();
            entity.Property(x => x.DisplayName).HasMaxLength(200).IsRequired();
            entity.Property(x => x.Description).HasMaxLength(500);
        });

        builder.Entity<TenantProviderConfig>(entity =>
        {
            entity.ToTable("TenantProviderConfigs");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.TenantId, x.ScenarioKey }).IsUnique().HasDatabaseName("IX_TenantProviderConfigs_Tenant_Scenario");
            entity.Property(x => x.ProviderKey).HasMaxLength(50).IsRequired();
            entity.Property(x => x.ScenarioKey).HasMaxLength(100).IsRequired();
            entity.Property(x => x.PublicConfigJson).HasColumnName("PublicConfigJson").IsRequired();
            entity.Property(x => x.SecretConfigCiphertext).HasColumnName("SecretConfigCiphertext");
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<SmsCode>(entity =>
        {
            entity.ToTable("SmsCodes");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.TenantId, x.PhoneNumber, x.Purpose, x.CreatedAt }).HasDatabaseName("IX_SmsCodes_Tenant_Phone_Purpose_Created");
            entity.Property(x => x.PhoneNumber).HasMaxLength(32).IsRequired();
            entity.Property(x => x.CodeHash).HasMaxLength(200).IsRequired();
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<ApplicationUser>(entity =>
        {
            entity.ToTable("Users");
            entity.HasIndex(x => new { x.NormalizedUserName, x.TenantId }).IsUnique().HasDatabaseName("IX_Users_UserName_TenantId");
            entity.HasIndex(x => x.TenantId);
            entity.HasIndex(x => new { x.TenantId, x.PhoneNumber }).IsUnique().HasFilter("\"PhoneNumber\" IS NOT NULL").HasDatabaseName("IX_Users_TenantId_PhoneNumber");
            entity.Property(x => x.DisplayName).HasMaxLength(200);
        });

        builder.Entity<IdentityRole<Guid>>(entity =>
        {
            entity.ToTable("Roles");
            entity.Property<Guid?>("TenantId");
            entity.HasIndex("TenantId");
        });

        builder.Entity<IdentityUserRole<Guid>>(entity => entity.ToTable("UserRoles"));
        builder.Entity<IdentityUserClaim<Guid>>(entity => entity.ToTable("UserClaims"));
        builder.Entity<IdentityUserLogin<Guid>>(entity => entity.ToTable("UserLogins"));
        builder.Entity<IdentityUserToken<Guid>>(entity => entity.ToTable("UserTokens"));
        builder.Entity<IdentityRoleClaim<Guid>>(entity => entity.ToTable("RoleClaims"));

        builder.Entity<OpenIddictEntityFrameworkCoreApplication<Guid>>(entity =>
        {
            entity.ToTable("Applications");
            entity.Property<Guid?>("TenantId");
            entity.HasIndex("TenantId");
        });

        builder.Entity<OpenIddictEntityFrameworkCoreAuthorization<Guid>>(entity =>
        {
            entity.ToTable("Authorizations");
            entity.Property<Guid?>("TenantId");
            entity.HasIndex("TenantId");
        });

        builder.Entity<OpenIddictEntityFrameworkCoreScope<Guid>>(entity =>
        {
            entity.ToTable("Scopes");
            entity.Property<Guid?>("TenantId");
            entity.HasIndex("TenantId");
        });

        builder.Entity<OpenIddictEntityFrameworkCoreToken<Guid>>(entity =>
        {
            entity.ToTable("Tokens");
            entity.Property<Guid?>("TenantId");
            entity.HasIndex("TenantId");
        });
    }
}
