using System.Text.Json.Serialization;

namespace abcsxl.identity.Domain.Enums;

/// <summary>
/// 客户端渠道类型：用于区分公开 C 端、管理后台与服务端客户端，并决定账号层级与授权类型边界。
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ClientChannel
{
    /// <summary>公开/移动端/C 端客户端，禁止后台账号登录。</summary>
    Public = 1,

    /// <summary>管理后台客户端，允许后台账号登录。</summary>
    Admin = 2,

    /// <summary>服务端客户端，仅允许 client_credentials，不允许用户登录。</summary>
    Service = 3
}
