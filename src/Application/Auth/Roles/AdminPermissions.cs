using abcsxl.identity.Application.Auth.TenantSettings;

namespace abcsxl.identity.Application.Auth.Roles;

/// <summary>
/// 身份服务管理台权限编码目录与预置角色名常量。
/// </summary>
public static class AdminPermissions
{
    /// <summary>平台角色统一前缀（仅系统租户可用）。</summary>
    public const string PlatformPrefix = "platform_";

    /// <summary>租户角色统一前缀（普通租户自动添加，也用于业务角色写入令牌）。</summary>
    public const string TenantPrefix = "tenant_";

    /// <summary>预置平台管理员角色名（全权，固定不可修改）。</summary>
    public const string PlatformAdminRole = "platform_admin";

    /// <summary>预置平台操作员角色名。</summary>
    public const string PlatformOperatorRole = "platform_operator";

    /// <summary>预置平台审计员角色名。</summary>
    public const string PlatformAuditorRole = "platform_auditor";

    /// <summary>预置租户管理员角色名（全权，固定不可修改）。</summary>
    public const string TenantAdminRole = "tenant_admin";

    /// <summary>预置租户操作员角色名。</summary>
    public const string TenantOperatorRole = "tenant_operator";

    /// <summary>预置租户审计员角色名。</summary>
    public const string TenantAuditorRole = "tenant_auditor";

    /// <summary>角色/权限查看。</summary>
    public const string RolesView = "roles.view";
    /// <summary>角色/权限管理（新建、编辑、删除、分配）。</summary>
    public const string RolesManage = "roles.manage";
    /// <summary>用户查看。</summary>
    public const string UsersView = "users.view";
    /// <summary>用户管理（新建、编辑、重置密码、启停、解锁、软删恢复）。</summary>
    public const string UsersManage = "users.manage";
    /// <summary>用户彻底删除（物理删除）。</summary>
    public const string UsersHardDelete = "users.hard_delete";
    /// <summary>客户端查看。</summary>
    public const string ClientsView = "clients.view";
    /// <summary>客户端管理。</summary>
    public const string ClientsManage = "clients.manage";
    /// <summary>Scope 查看。</summary>
    public const string ScopesView = "scopes.view";
    /// <summary>Scope 管理。</summary>
    public const string ScopesManage = "scopes.manage";
    /// <summary>Provider 配置查看。</summary>
    public const string ProvidersView = "providers.view";
    /// <summary>Provider 配置管理。</summary>
    public const string ProvidersManage = "providers.manage";
    /// <summary>租户品牌资料查看。</summary>
    public const string BrandView = "brand.view";
    /// <summary>租户品牌资料管理。</summary>
    public const string BrandManage = "brand.manage";
    /// <summary>租户密钥查看。</summary>
    public const string KeysView = "keys.view";
    /// <summary>租户密钥管理（生成、激活、禁用、删除）。</summary>
    public const string KeysManage = "keys.manage";
    /// <summary>租户列表查看（平台能力）。</summary>
    public const string TenantsView = "tenants.view";
    /// <summary>租户创建与更新（平台能力）。</summary>
    public const string TenantsManage = "tenants.manage";
    /// <summary>审计日志查看。</summary>
    public const string AuditView = "audit.view";

    /// <summary>设置命名空间查看权限编码（例如 settings.login.view）。</summary>
    public static string SettingsNamespaceView(string @namespace) => $"settings.{@namespace.ToLowerInvariant()}.view";

    /// <summary>设置命名空间管理权限编码（例如 settings.login.manage）。</summary>
    public static string SettingsNamespaceManage(string @namespace) => $"settings.{@namespace.ToLowerInvariant()}.manage";

    /// <summary>内置设置命名空间列表（来自租户配置目录）。</summary>
    public static IReadOnlyList<string> SettingNamespaces { get; } = TenantSettingCatalog.Definitions
        .Select(x => x.Namespace.ToLowerInvariant())
        .Distinct()
        .OrderBy(x => x, StringComparer.Ordinal)
        .ToList();

    /// <summary>全部内置设置查看权限编码。</summary>
    public static IReadOnlyList<string> AllSettingViewPermissions { get; } = SettingNamespaces.Select(SettingsNamespaceView).ToList();

    /// <summary>全部内置设置管理权限编码。</summary>
    public static IReadOnlyList<string> AllSettingManagePermissions { get; } = SettingNamespaces.Select(SettingsNamespaceManage).ToList();

    /// <summary>权限定义（编码、分组、中文名称、说明）。</summary>
    public sealed record PermissionDefinition(string Code, string Group, string DisplayName, string Description);

    /// <summary>管理台全部可分配权限定义（按展示顺序排列）。</summary>
    public static IReadOnlyList<PermissionDefinition> Catalog { get; } = BuildCatalog();

    /// <summary>判断权限编码是否属于目录中的可分配权限。</summary>
    public static bool IsKnown(string permission) => Catalog.Any(x => string.Equals(x.Code, permission, StringComparison.Ordinal));

    /// <summary>判断权限编码是否可用于控制台角色（业务角色不可挂控制台权限）。</summary>
    public static bool IsConsolePermission(string permission) => IsKnown(permission);

    /// <summary>构造权限目录。</summary>
    private static IReadOnlyList<PermissionDefinition> BuildCatalog()
    {
        var list = new List<PermissionDefinition>
        {
            new(UsersView, "用户管理", "用户查看", "查看租户用户列表与详情"),
            new(UsersManage, "用户管理", "用户管理", "新建、编辑用户、重置密码、启停、解锁、软删与恢复"),
            new(UsersHardDelete, "用户管理", "用户彻底删除", "物理删除已软删除的用户"),
            new(RolesView, "角色权限", "角色查看", "查看租户角色列表与权限"),
            new(RolesManage, "角色权限", "角色管理", "新建、编辑、删除角色并分配权限"),
            new(ClientsView, "客户端管理", "客户端查看", "查看租户 OAuth 客户端"),
            new(ClientsManage, "客户端管理", "客户端管理", "新建、编辑、删除客户端"),
            new(ScopesView, "Scope 管理", "Scope 查看", "查看租户 Scope"),
            new(ScopesManage, "Scope 管理", "Scope 管理", "新建、编辑、删除 Scope"),
            new(ProvidersView, "Provider 配置", "Provider 查看", "查看租户登录 Provider 场景配置"),
            new(ProvidersManage, "Provider 配置", "Provider 管理", "保存并测试 Provider 场景配置"),
            new(BrandView, "品牌资料", "品牌资料查看", "查看租户品牌资料与主题"),
            new(BrandManage, "品牌资料", "品牌资料管理", "修改租户品牌资料与主题"),
            new(KeysView, "密钥管理", "密钥查看", "查看租户签名与加密密钥列表"),
            new(KeysManage, "密钥管理", "密钥管理", "生成、激活、禁用、删除租户密钥"),
            new(TenantsView, "租户管理", "租户查看", "查看租户列表（平台）"),
            new(TenantsManage, "租户管理", "租户管理", "创建与更新租户（平台）"),
            new(AuditView, "审计日志", "审计日志查看", "查看审计日志")
        };

        foreach (var ns in SettingNamespaces)
        {
            list.Add(new(SettingsNamespaceView(ns), "租户设置", $"设置查看（{ns}）", $"查看 {ns} 命名空间的生效值与覆盖值"));
            list.Add(new(SettingsNamespaceManage(ns), "租户设置", $"设置管理（{ns}）", $"修改与重置 {ns} 命名空间的租户配置"));
        }

        return list;
    }

    /// <summary>预置角色定义（角色名、显示名、描述、是否系统角色）。</summary>
    public sealed record PresetRole(string Name, string DisplayName, string Description);

    /// <summary>平台控制台三个预置角色。</summary>
    public static IReadOnlyList<PresetRole> PlatformPresetRoles { get; } =
    [
        new(PlatformAdminRole, "平台管理员", "平台控制台全权，固定不可修改"),
        new(PlatformOperatorRole, "平台操作员", "日常运维：用户、客户端、Scope、Provider、品牌、设置与租户查看，不含密钥管理、角色权限管理、租户创建与用户彻底删除"),
        new(PlatformAuditorRole, "平台审计员", "平台控制台只读并查看审计日志")
    ];

    /// <summary>普通租户控制台三个预置角色。</summary>
    public static IReadOnlyList<PresetRole> TenantPresetRoles { get; } =
    [
        new(TenantAdminRole, "租户管理员", "本租户管理台全权，固定不可修改"),
        new(TenantOperatorRole, "租户操作员", "日常运维：用户、客户端、Scope、Provider、品牌与设置管理，不含密钥管理、角色权限管理与用户彻底删除"),
        new(TenantAuditorRole, "租户审计员", "本租户管理台只读并查看审计日志")
    ];

    /// <summary>获取预置角色对应权限集合（管理员全权、操作员日常运维、审计员只读）。</summary>
    public static IReadOnlyList<string> GetPresetPermissions(string roleName)
    {
        var isPlatform = roleName.StartsWith(PlatformPrefix, StringComparison.Ordinal);
        // 租户控制台角色不包含平台级租户管理权限（tenants.view / tenants.manage），保证职责边界纯粹。
        var all = Catalog.Select(x => x.Code)
            .Where(x => isPlatform || (x != TenantsView && x != TenantsManage))
            .ToList();
        if (string.Equals(roleName, PlatformAdminRole, StringComparison.Ordinal) || string.Equals(roleName, TenantAdminRole, StringComparison.Ordinal))
            return all;
        if (string.Equals(roleName, PlatformOperatorRole, StringComparison.Ordinal) || string.Equals(roleName, TenantOperatorRole, StringComparison.Ordinal))
        {
            var operatorPermissions = new List<string>
            {
                UsersView, UsersManage,
                RolesView,
                ClientsView, ClientsManage,
                ScopesView, ScopesManage,
                ProvidersView, ProvidersManage,
                BrandView, BrandManage,
                KeysView,
                AuditView
            };
            operatorPermissions.AddRange(AllSettingViewPermissions);
            operatorPermissions.AddRange(AllSettingManagePermissions);
            if (isPlatform)
                operatorPermissions.Add(TenantsView);
            // 操作员不含审计日志查看（保持审计员职责分离）。
            operatorPermissions.Remove(AuditView);
            return operatorPermissions.Distinct().ToList();
        }

        // 审计员：全部只读权限（含租户查看与审计日志）。
        var auditor = new List<string>
        {
            UsersView, RolesView, ClientsView, ScopesView, ProvidersView, BrandView, KeysView, AuditView
        };
        auditor.AddRange(AllSettingViewPermissions);
        if (isPlatform)
            auditor.Add(TenantsView);
        return auditor.Distinct().ToList();
    }
}
