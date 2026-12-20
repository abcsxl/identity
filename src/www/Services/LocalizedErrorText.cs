using abcsxl.identity.Application.Auth;
using Microsoft.Extensions.Localization;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 界面错误文案映射：认证服务保持错误码单语，展示层按错误码取本地化文案，
/// 资源缺失时回退到异常原文。
/// </summary>
public static class LocalizedErrorText
{
    /// <summary>按异常错误码返回当前界面语言的文案。</summary>
    public static string From(IStringLocalizer<SharedResource> localizer, AuthOperationException exception)
    {
        var localized = localizer[$"Error.{exception.Code}"];
        return localized.ResourceNotFound ? exception.Message : localized.Value;
    }
}
