using com.abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

namespace com.abcsxl.identity.Infrastructure.Persistence;

/// <summary>
/// 认证服务 EF Core 上下文：Identity 用户/角色、OpenIddict 客户端与令牌、租户表统一落在 PostgreSQL 的 identity schema。
/// </summary>
public class IdentityDbContext : IdentityDbContext<ApplicationUser, IdentityRole<Guid>, Guid>
{
    /// <summary>认证服务在共享 db_identity 库中使用的独立 PostgreSQL schema，避免与旧服务表冲突。</summary>
    public const string DatabaseSchema = "identity";

    /// <summary>租户表。</summary>
    public DbSet<Tenant> Tenants => Set<Tenant>();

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

        builder.Entity<ApplicationUser>(entity =>
        {
            entity.ToTable("Users");
            entity.HasIndex(x => new { x.NormalizedUserName, x.TenantId }).IsUnique().HasDatabaseName("IX_Users_UserName_TenantId");
            entity.HasIndex(x => x.TenantId);
            entity.HasIndex(x => x.PhoneNumber).HasFilter("\"PhoneNumber\" IS NOT NULL");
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
