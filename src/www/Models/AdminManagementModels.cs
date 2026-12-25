using abcsxl.identity.Application.Auth.Audit;
using abcsxl.identity.Application.Auth.Keys;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;

namespace abcsxl.identity.www.Models;

/// <summary>租户管理页视图模型。</summary>
public class AdminTenantsViewModel
{
    /// <summary>租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();

    /// <summary>当前页码。</summary>
    public int Page { get; set; } = 1;
    /// <summary>每页条数。</summary>
    public int PageSize { get; set; } = 20;
    /// <summary>总条数。</summary>
    public int Total { get; set; }

    /// <summary>提示消息。</summary>
    public string? Message { get; set; }

    /// <summary>当前登录用户名。</summary>
    public string UserName { get; set; } = string.Empty;
}

/// <summary>租户设置页视图模型。</summary>
public class AdminSettingsViewModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>按命名空间分组的配置。</summary>
    public IReadOnlyList<TenantSettingGroupViewModel> Groups { get; set; } = Array.Empty<TenantSettingGroupViewModel>();
    /// <summary>提示消息。</summary>
    public string? Message { get; set; }
}

/// <summary>单个配置命名空间分组视图模型。</summary>
public class TenantSettingGroupViewModel
{
    /// <summary>命名空间。</summary>
    public string Namespace { get; set; } = string.Empty;
    /// <summary>配置定义。</summary>
    public IReadOnlyList<TenantSettingDefinition> Definitions { get; set; } = Array.Empty<TenantSettingDefinition>();
    /// <summary>生效值。</summary>
    public IReadOnlyDictionary<string, string> Values { get; set; } = new Dictionary<string, string>();
    /// <summary>租户显式覆盖值。</summary>
    public IReadOnlyDictionary<string, string> Overrides { get; set; } = new Dictionary<string, string>();
    /// <summary>当前登录用户是否拥有该命名空间的管理权限（无管理权限时页面只读展示）。</summary>
    public bool CanManage { get; set; }
}

/// <summary>设置表单提交模型。</summary>
public class SettingsFormModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>表单值，键为 namespace.key。</summary>
    public Dictionary<string, string?> Values { get; set; } = new();
}

/// <summary>租户密钥管理页视图模型。</summary>
public class AdminKeysViewModel
{
    /// <summary>目标租户主键。</summary>
    public Guid TenantId { get; set; }
    /// <summary>目标租户 Code。</summary>
    public string TenantCode { get; set; } = string.Empty;
    /// <summary>目标租户展示名。</summary>
    public string TenantDisplayName { get; set; } = string.Empty;
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>密钥列表（公开信息）。</summary>
    public IReadOnlyList<TenantKeyInfo> Keys { get; set; } = Array.Empty<TenantKeyInfo>();
    /// <summary>提示消息。</summary>
    public string? Message { get; set; }
}

/// <summary>审计日志页视图模型。</summary>
public class AdminAuditViewModel
{
    /// <summary>筛选目标租户。</summary>
    public Guid? TenantId { get; set; }
    /// <summary>筛选动作。</summary>
    public string? Action { get; set; }
    /// <summary>是否平台管理员。</summary>
    public bool IsPlatformAdmin { get; set; }
    /// <summary>可选租户列表。</summary>
    public IReadOnlyList<Tenant> Tenants { get; set; } = Array.Empty<Tenant>();
    /// <summary>审计日志列表。</summary>
    public IReadOnlyList<AuditLogItem> Logs { get; set; } = Array.Empty<AuditLogItem>();
}
