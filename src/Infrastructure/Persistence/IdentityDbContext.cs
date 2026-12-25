using abcsxl.identity.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

namespace abcsxl.identity.Infrastructure.Persistence;

/// <summary>
/// 认证服务 EF Core 上下文：Identity 用户/角色、OpenIddict 客户端与令牌、租户表统一落在 PostgreSQL 的 identity schema。
/// </summary>
public class IdentityDbContext : IdentityDbContext<ApplicationUser, ApplicationRole, Guid>
{
    /// <summary>认证服务在共享 db_identity 库中使用的独立 PostgreSQL schema，避免与旧服务表冲突。</summary>
    public const string DatabaseSchema = "identity";

    /// <summary>租户表。</summary>
    public DbSet<Tenant> Tenants => Set<Tenant>();

    /// <summary>租户资料与品牌表（与租户一对一）。</summary>
    public DbSet<TenantProfile> TenantProfiles => Set<TenantProfile>();

    /// <summary>租户 Provider 场景配置表。</summary>
    public DbSet<TenantProviderConfig> TenantProviderConfigs => Set<TenantProviderConfig>();

    /// <summary>短信验证码记录表。</summary>
    public DbSet<SmsCode> SmsCodes => Set<SmsCode>();

    /// <summary>租户配置表。</summary>
    public DbSet<TenantSetting> TenantSettings => Set<TenantSetting>();

    /// <summary>审计日志表。</summary>
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    /// <summary>租户密钥表。</summary>
    public DbSet<TenantKey> TenantKeys => Set<TenantKey>();

    /// <summary>角色权限关联表。</summary>
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();

    /// <summary>租户客户端策略表。</summary>
    public DbSet<TenantClientPolicy> TenantClientPolicies => Set<TenantClientPolicy>();

    /// <summary>租户 Scope 表。</summary>
    public DbSet<TenantScope> TenantScopes => Set<TenantScope>();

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
            entity.HasIndex(x => x.Code).IsUnique().HasDatabaseName("IX_Tenants_Code");
            entity.Property(x => x.Code).HasMaxLength(100).IsRequired();
            entity.Property(x => x.DisplayName).HasMaxLength(200).IsRequired();
            entity.Property(x => x.Description).HasMaxLength(500);
            entity.Property(x => x.IsMaster).HasDefaultValue(false);
        });

        builder.Entity<TenantProfile>(entity =>
        {
            entity.ToTable("TenantProfiles");
            entity.HasKey(x => x.TenantId);
            entity.Property(x => x.BrandName).HasMaxLength(100);
            entity.Property(x => x.PrimaryColor).HasMaxLength(7).IsRequired();
            entity.Property(x => x.BackgroundColor).HasMaxLength(7).IsRequired();
            entity.Property(x => x.LoginTitle).HasMaxLength(200);
            entity.Property(x => x.LoginSubtitle).HasMaxLength(300);
            entity.Property(x => x.FooterText).HasMaxLength(500);
            entity.Property(x => x.SupportEmail).HasMaxLength(200);
            entity.Property(x => x.SupportPhone).HasMaxLength(50);
            entity.Property(x => x.WebsiteUrl).HasMaxLength(500);
            entity.Property(x => x.TermsUrl).HasMaxLength(500);
            entity.Property(x => x.PrivacyUrl).HasMaxLength(500);
            entity.Property(x => x.LogoContentType).HasMaxLength(100);
            entity.Property(x => x.FaviconContentType).HasMaxLength(100);
            entity.HasOne<Tenant>().WithOne().HasForeignKey<TenantProfile>(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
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

        builder.Entity<TenantSetting>(entity =>
        {
            entity.ToTable("TenantSettings");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.TenantId, x.Namespace, x.Key }).IsUnique().HasDatabaseName("IX_TenantSettings_Tenant_Namespace_Key");
            entity.Property(x => x.Namespace).HasMaxLength(100).IsRequired();
            entity.Property(x => x.Key).HasMaxLength(100).IsRequired();
            entity.Property(x => x.Value).HasMaxLength(1000).IsRequired();
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<TenantScope>(entity =>
        {
            entity.ToTable("TenantScopes");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.TenantId, x.Name }).IsUnique().HasDatabaseName("IX_TenantScopes_Tenant_Name");
            entity.Property(x => x.Name).HasMaxLength(128).IsRequired();
            entity.Property(x => x.DisplayName).HasMaxLength(200).IsRequired();
            entity.Property(x => x.Description).HasMaxLength(500);
            entity.Property(x => x.Audiences).HasMaxLength(1000).IsRequired();
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<TenantClientPolicy>(entity =>
        {
            entity.ToTable("TenantClientPolicies");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => x.ClientId).IsUnique().HasDatabaseName("IX_TenantClientPolicies_ClientId");
            entity.HasIndex(x => x.TenantId);
            entity.Property(x => x.ClientId).HasMaxLength(200).IsRequired();
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<TenantKey>(entity =>
        {
            entity.ToTable("TenantKeys");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.TenantId, x.Kid }).IsUnique().HasDatabaseName("IX_TenantKeys_Tenant_Kid");
            entity.HasIndex(x => new { x.TenantId, x.Purpose, x.Status }).HasDatabaseName("IX_TenantKeys_Tenant_Purpose_Status");
            entity.Property(x => x.Kid).HasMaxLength(100).IsRequired();
            entity.Property(x => x.Algorithm).HasMaxLength(50).IsRequired();
            entity.Property(x => x.PublicCertificatePem).IsRequired();
            entity.Property(x => x.PrivateKeyEncrypted).IsRequired();
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<AuditLog>(entity =>
        {
            entity.ToTable("AuditLogs");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.TenantId, x.CreatedAt }).HasDatabaseName("IX_AuditLogs_Tenant_Created");
            entity.HasIndex(x => x.Action);
            entity.Property(x => x.Action).HasMaxLength(100).IsRequired();
            entity.Property(x => x.ActorUserName).HasMaxLength(200);
            entity.Property(x => x.ResourceType).HasMaxLength(100);
            entity.Property(x => x.ResourceId).HasMaxLength(200);
            entity.Property(x => x.Detail).HasMaxLength(1000);
            entity.Property(x => x.IpAddress).HasMaxLength(64);
        });

        builder.Entity<ApplicationUser>(entity =>
        {
            entity.ToTable("Users");
            // 用户名唯一性只按租户隔离：覆盖 Identity 默认的全局唯一 UserNameIndex 为非唯一，保留复合唯一索引。
            entity.HasIndex(x => x.NormalizedUserName).HasDatabaseName("UserNameIndex").IsUnique(false);
            entity.HasIndex(x => new { x.NormalizedUserName, x.TenantId }).IsUnique().HasDatabaseName("IX_Users_UserName_TenantId");
            entity.HasIndex(x => x.TenantId);
            entity.HasIndex(x => new { x.TenantId, x.PhoneNumber }).IsUnique().HasFilter("\"PhoneNumber\" IS NOT NULL").HasDatabaseName("IX_Users_TenantId_PhoneNumber");
            entity.Property(x => x.DisplayName).HasMaxLength(200);
            entity.Property(x => x.AvatarUrl).HasMaxLength(500);
        });

        builder.Entity<RolePermission>(entity =>
        {
            entity.ToTable("RolePermissions");
            entity.HasKey(x => x.Id);
            entity.HasIndex(x => new { x.RoleId, x.Permission }).IsUnique().HasDatabaseName("IX_RolePermissions_Role_Permission");
            entity.Property(x => x.Permission).HasMaxLength(100).IsRequired();
            entity.HasOne<ApplicationRole>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<ApplicationRole>(entity =>
        {
            entity.ToTable("Roles");
            // 角色名只要求租户内唯一：覆盖 Identity 默认的全局唯一 RoleNameIndex，保留 (TenantId, NormalizedName) 复合唯一索引。
            entity.HasIndex(x => x.NormalizedName).HasDatabaseName("RoleNameIndex").IsUnique(false);
            entity.HasIndex(x => new { x.TenantId, x.NormalizedName }).IsUnique().HasDatabaseName("IX_Roles_TenantId_NormalizedName");
            entity.HasIndex(x => x.TenantId);
            entity.Property(x => x.TenantId).IsRequired();
            entity.Property(x => x.DisplayName).HasMaxLength(200).IsRequired();
            entity.Property(x => x.Description).HasMaxLength(500);
            entity.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Cascade);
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
