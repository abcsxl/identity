namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 控制台角色到权限编码的关联实体（角色权限表）；业务角色不持有控制台权限。
/// </summary>
public class RolePermission
{
    /// <summary>主键。</summary>
    public Guid Id { get; private set; } = Guid.NewGuid();

    /// <summary>角色主键。</summary>
    public Guid RoleId { get; private set; }

    /// <summary>权限编码（如 users.manage、settings.login.view）。</summary>
    public string Permission { get; private set; } = string.Empty;

    /// <summary>EF Core 所需的私有构造函数。</summary>
    private RolePermission() { }

    /// <summary>创建一条角色权限关联。</summary>
    public static RolePermission Create(Guid roleId, string permission)
    {
        if (roleId == Guid.Empty)
            throw new ArgumentException("角色主键不能为空。", nameof(roleId));
        if (string.IsNullOrWhiteSpace(permission))
            throw new ArgumentException("权限编码不能为空。", nameof(permission));

        return new RolePermission
        {
            Id = Guid.NewGuid(),
            RoleId = roleId,
            Permission = permission.Trim()
        };
    }
}
