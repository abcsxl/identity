namespace abcsxl.identity.Domain.Enums;

/// <summary>
/// 角色类型：区分控制台角色（影响身份服务自身管理台权限）与业务角色（开启授权决策后写入令牌）。
/// </summary>
public enum RoleKind
{
    /// <summary>平台控制台角色，仅存在于系统租户，拥有身份服务平台管理面权限。</summary>
    PlatformConsole = 1,

    /// <summary>租户控制台角色，存在于普通租户，拥有本租户管理台权限。</summary>
    TenantConsole = 2,

    /// <summary>租户业务角色，不控制管理台权限，仅在租户开启 RBAC 后写入访问令牌。</summary>
    TenantBusiness = 3
}
