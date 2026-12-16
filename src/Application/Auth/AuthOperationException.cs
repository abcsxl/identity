namespace abcsxl.identity.Application.Auth;

/// <summary>
/// 认证业务异常：携带统一错误码、中文提示与建议 HTTP 状态码，供 API 层统一映射。
/// </summary>
public sealed class AuthOperationException : Exception
{
    /// <summary>统一错误码（如 SMS_INVALID、PHONE_OCCUPIED）。</summary>
    public string Code { get; }

    /// <summary>建议返回的 HTTP 状态码。</summary>
    public int StatusCode { get; }

    /// <summary>构造函数。</summary>
    public AuthOperationException(string code, string message, int statusCode = 400) : base(message)
    {
        Code = code;
        StatusCode = statusCode;
    }
}
