using abcsxl.identity.Application.Auth;
using abcsxl.identity.Infrastructure.Accounts;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Identity.Tests;

/// <summary>手机号 E.164 归一化。</summary>
public class PhoneNumberNormalizerTests
{
    private static PhoneNumberNormalizer Create(string? defaultRegion = null)
    {
        var values = new Dictionary<string, string?>();
        if (defaultRegion is not null)
            values["Phone:DefaultRegion"] = defaultRegion;
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        return new PhoneNumberNormalizer(configuration);
    }

    /// <summary>裸号按默认区域补国家码，已带国家码的保持 E.164。</summary>
    [Theory]
    [InlineData("13800138000", "+8613800138000")]
    [InlineData("+86 138-0013-8000", "+8613800138000")]
    [InlineData("8613800138000", "+8613800138000")]
    public void Normalize_ReturnsE164(string input, string expected)
    {
        Assert.Equal(expected, Create().Normalize(input));
    }

    /// <summary>无效号码抛业务异常。</summary>
    [Theory]
    [InlineData("abc")]
    [InlineData("123")]
    [InlineData("")]
    public void Normalize_Invalid_Throws(string input)
    {
        Assert.Throws<AuthOperationException>(() => Create().Normalize(input));
    }
}
