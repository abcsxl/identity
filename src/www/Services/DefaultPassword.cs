using ToolGood.Words.Pinyin;

namespace abcsxl.identity.www.Services;

/// <summary>
/// 控制台默认密码生成：默认密码与用户名一致；用户名含中文时转换为全拼小写，
/// 便于用户在密码框输入。所有使用默认密码创建的账号都强制首次登录改密。
/// </summary>
public static class DefaultPassword
{
    /// <summary>按用户名生成默认密码。</summary>
    public static string FromUserName(string? userName)
    {
        var name = (userName ?? string.Empty).Trim();
        if (name.Length == 0)
            return string.Empty;
        if (name.Any(IsChinese))
            return WordsHelper.GetPinyin(name, false).ToLowerInvariant();
        return name;
    }

    /// <summary>是否为中文字符。</summary>
    private static bool IsChinese(char c) => c >= '\u4e00' && c <= '\u9fff';
}
