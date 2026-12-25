using abcsxl.identity.Domain.Enums;
using Microsoft.AspNetCore.Identity;

namespace abcsxl.identity.Domain.Entities;

/// <summary>
/// 租户级角色实体：一张 Roles 表按 TenantId 承载平台控制台角色、租户控制台角色与租户业务角色。
/// </summary>
public class ApplicationRole : IdentityRole<Guid>
{
    /// <summary>角色所属租户主键（系统租户即平台角色所在租户）。</summary>
    public Guid TenantId { get; set; }

    /// <summary>角色类型（平台控制台 / 租户控制台 / 租户业务），创建后不可修改。</summary>
    public RoleKind Kind { get; set; }

    /// <summary>是否系统预置角色；系统角色不可改名、不可删除且权限固定。</summary>
    public bool IsSystem { get; set; }

    /// <summary>角色展示名称。</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>角色描述，可选。</summary>
    public string? Description { get; set; }

    /// <summary>角色创建时间（UTC）。</summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>EF Core 所需的构造函数。</summary>
    public ApplicationRole() { }

    /// <summary>创建一个租户级角色。</summary>
    public static ApplicationRole Create(Guid tenantId, string name, string displayName, RoleKind kind, bool isSystem, string? description = null)
    {
        if (tenantId == Guid.Empty)
            throw new ArgumentException("角色必须归属租户。", nameof(tenantId));
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("角色名称不能为空。", nameof(name));
        if (string.IsNullOrWhiteSpace(displayName))
            throw new ArgumentException("角色显示名称不能为空。", nameof(displayName));

        return new ApplicationRole
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = name.Trim().ToLowerInvariant(),
            NormalizedName = name.Trim().ToUpperInvariant(),
            DisplayName = displayName.Trim(),
            Description = description,
            Kind = kind,
            IsSystem = isSystem,
            CreatedAt = DateTime.UtcNow
        };
    }

    /// <summary>更新角色展示信息（名称与类型不可修改）。</summary>
    public void UpdateProfile(string displayName, string? description)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            throw new ArgumentException("角色显示名称不能为空。", nameof(displayName));

        DisplayName = displayName.Trim();
        Description = description;
    }
}
