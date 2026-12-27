using ToolGood.Words.Pinyin;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 控制台默认密码生成：默认密码 = 用户名（中文转全拼）小写 + 后缀。
/// 与 BearingBang 规则保持一致（Admin.InitialPasswordSuffix 默认 @123456）；
/// 后缀可通过配置覆盖。所有使用默认密码创建的账号都强制首次登录改密。
/// </summary>
public static class DefaultPassword
{
    /// <summary>默认后缀（与 BearingBang Admin.InitialPasswordSuffix 默认值一致）。</summary>
    public const string DefaultSuffix = "@123456";

    /// <summary>按用户名生成默认密码；suffix 为空时使用 <see cref="DefaultSuffix"/>。</summary>
    public static string FromUserName(string? userName, string? suffix = null)
    {
        var name = (userName ?? string.Empty).Trim();
        if (name.Length == 0)
            return string.Empty;

        var baseName = name.Any(IsChinese)
            ? WordsHelper.GetPinyin(name, false).ToLowerInvariant()
            : name.ToLowerInvariant();

        var actualSuffix = string.IsNullOrWhiteSpace(suffix) ? DefaultSuffix : suffix;
        return baseName + actualSuffix;
    }

    /// <summary>是否为中文字符。</summary>
    private static bool IsChinese(char c) => c >= '\u4e00' && c <= '\u9fff';
}
