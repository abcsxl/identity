using abcsxl.identity.www.Services;
using Xunit;

namespace Identity.Tests;

/// <summary>控制台默认密码生成。</summary>
public class DefaultPasswordTests
{
    /// <summary>英文用户名原样使用，中文用户名转全拼小写。</summary>
    [Theory]
    [InlineData("operator", "operator")]
    [InlineData("  Operator  ", "Operator")]
    [InlineData("测试员", "ceshiyuan")]
    [InlineData("张三abc", "zhangsanabc")]
    public void FromUserName_UsesNameOrPinyin(string input, string expected)
    {
        Assert.Equal(expected, DefaultPassword.FromUserName(input));
    }

    /// <summary>空用户名返回空串。</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void FromUserName_EmptyReturnsEmpty(string? input)
    {
        Assert.Equal(string.Empty, DefaultPassword.FromUserName(input));
    }
}
