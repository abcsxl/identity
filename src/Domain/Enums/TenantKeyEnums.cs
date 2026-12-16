namespace abcsxl.identity.Domain.Enums;

/// <summary>
/// 租户密钥用途。
/// </summary>
public enum TenantKeyPurpose
{
    /// <summary>令牌签名。</summary>
    Signing = 1,

    /// <summary>令牌加密。</summary>
    Encryption = 2
}

/// <summary>
/// 租户密钥状态。
/// </summary>
public enum TenantKeyStatus
{
    /// <summary>当前使用中（同一租户同用途仅允许一个 Active）。</summary>
    Active = 1,

    /// <summary>旧密钥保留（用于验签/解密旧令牌）。</summary>
    Passive = 2,

    /// <summary>已禁用（不再用于签发/验签/解密）。</summary>
    Disabled = 3
}
