using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace com.abcsxl.identity.Infrastructure.Persistence;

/// <summary>
/// 设计时 DbContext 工厂：供 dotnet ef 生成 PostgreSQL 迁移使用，连接串优先从环境变量读取。
/// </summary>
public class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<IdentityDbContext>
{
    /// <summary>创建用于迁移生成的设计时上下文。</summary>
    public IdentityDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable("ConnectionStrings__DefaultConnection")
            ?? "Host=localhost;Port=5432;Database=db_identity;Username=postgres;Password=postgres;Timezone=UTC";

        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(connectionString, npgsql => npgsql.MigrationsAssembly(typeof(IdentityDbContext).Assembly.FullName))
            .Options;

        return new IdentityDbContext(options);
    }
}
