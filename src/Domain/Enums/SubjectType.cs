namespace abcsxl.identity.Domain.Enums;

/// <summary>
/// 第三方平台应用主体类型，用于驱动 Provider 场景能力矩阵。
/// </summary>
public enum SubjectType
{
    /// <summary>个人主体。</summary>
    Personal = 1,

    /// <summary>企业主体。</summary>
    Enterprise = 2,

    /// <summary>个体工商户（按企业类权限处理）。</summary>
    IndividualBusiness = 3
}
