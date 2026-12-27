using abcsxl.identity.Application.Auth;
using abcsxl.identity.Application.Auth.Extensions;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Infrastructure.Accounts;
using Xunit;

namespace Identity.Tests;

/// <summary>租户设置值规范化：字符串类型与新增默认密码后缀、短信配置项。</summary>
public class TenantSettingsServiceTests
{
    /// <summary>NormalizeValue 是纯内存逻辑，不访问数据库与目录注册表，测试时可用空依赖。</summary>
    private static TenantSettingsService CreateService() => new(null!, null!);

    /// <summary>新增配置项存在且类型、默认值与边界符合约定。</summary>
    [Fact]
    public void Catalog_ContainsNewDefinitionsWithExpectedBounds()
    {
        var suffix = TenantSettingCatalog.Find("password", "defaultSuffix");
        Assert.NotNull(suffix);
        Assert.Equal(TenantSettingValueType.String, suffix!.ValueType);
        Assert.Equal("@123456", suffix.DefaultValue);
        Assert.Equal(32, suffix.MaxLength);

        var expiry = TenantSettingCatalog.Find("sms", "codeExpirySeconds");
        Assert.NotNull(expiry);
        Assert.Equal("300", expiry!.DefaultValue);
        Assert.Equal(30, expiry.MinValue);
        Assert.Equal(1800, expiry.MaxValue);

        var attempts = TenantSettingCatalog.Find("sms", "maxAttempts");
        Assert.NotNull(attempts);
        Assert.Equal("5", attempts!.DefaultValue);
        Assert.Equal(1, attempts.MinValue);
        Assert.Equal(20, attempts.MaxValue);
    }

    /// <summary>字符串设置去除首尾空白后原样保存，保留符号与大小写。</summary>
    [Fact]
    public void NormalizeValue_StringTrimsAndKeepsContent()
    {
        var service = CreateService();
        var definition = TenantSettingCatalog.Find("password", "defaultSuffix")!;
        Assert.Equal("@Abc123", service.NormalizeValue(definition, "  @Abc123  "));
    }

    /// <summary>字符串设置拒绝内嵌空白、控制字符与超长值。</summary>
    [Theory]
    [InlineData("@123 456")]
    [InlineData("@123\t456")]
    [InlineData("@123\u0001456")]
    public void NormalizeValue_StringRejectsWhitespaceOrControlCharacters(string raw)
    {
        var service = CreateService();
        var definition = TenantSettingCatalog.Find("password", "defaultSuffix")!;
        var ex = Assert.Throws<AuthOperationException>(() => service.NormalizeValue(definition, raw));
        Assert.Equal("INVALID_SETTING_VALUE", ex.Code);
    }

    /// <summary>字符串设置超过最大长度时拒绝保存。</summary>
    [Fact]
    public void NormalizeValue_StringRejectsTooLongValue()
    {
        var service = CreateService();
        var definition = TenantSettingCatalog.Find("password", "defaultSuffix")!;
        var ex = Assert.Throws<AuthOperationException>(() => service.NormalizeValue(definition, "@" + new string('1', 32)));
        Assert.Equal("INVALID_SETTING_VALUE", ex.Code);
    }

    /// <summary>短信有效期与尝试次数遵守新配置的硬边界。</summary>
    [Theory]
    [InlineData("codeExpirySeconds", "29")]
    [InlineData("codeExpirySeconds", "1801")]
    [InlineData("maxAttempts", "0")]
    [InlineData("maxAttempts", "21")]
    public void NormalizeValue_NewSmsSettingsRejectOutOfRangeValues(string key, string raw)
    {
        var service = CreateService();
        var definition = TenantSettingCatalog.Find("sms", key)!;
        var ex = Assert.Throws<AuthOperationException>(() => service.NormalizeValue(definition, raw));
        Assert.Equal("INVALID_SETTING_VALUE", ex.Code);
    }
}
