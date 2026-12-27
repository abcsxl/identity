using abcsxl.identity.www.Services;
using Xunit;

namespace Identity.Tests;

/// <summary>控制台默认密码生成。</summary>
public class DefaultPasswordTests
{
    /// <summary>英文用户名小写后追加默认后缀；中文用户名转全拼小写后追加后缀。</summary>
    [Theory]
    [InlineData("operator", "operator@123456")]
    [InlineData("  Operator  ", "operator@123456")]
    [InlineData("admin", "admin@123456")]
    [InlineData("测试员", "ceshiyuan@123456")]
    [InlineData("张三abc", "zhangsanabc@123456")]
    public void FromUserName_UsesLowerNameOrPinyinWithDefaultSuffix(string input, string expected)
    {
        Assert.Equal(expected, DefaultPassword.FromUserName(input));
    }

    /// <summary>支持自定义后缀（与系统配置 Admin/Identity 的后缀口径一致）。</summary>
    [Fact]
    public void FromUserName_UsesCustomSuffix()
    {
        Assert.Equal("admin@abc", DefaultPassword.FromUserName("Admin", "@abc"));
    }

    /// <summary>后缀为空时回退默认后缀，避免生成不满足策略的密码。</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void FromUserName_EmptySuffixFallsBackToDefault(string? suffix)
    {
        Assert.Equal("admin@123456", DefaultPassword.FromUserName("admin", suffix));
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

