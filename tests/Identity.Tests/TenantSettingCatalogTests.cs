using System.Globalization;
using System.Resources;
using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.www;
using Xunit;

namespace Identity.Tests;

/// <summary>租户设置目录与资源键。</summary>
public class TenantSettingCatalogTests
{
    private const string ResourceBaseName = "abcsxl.identity.www.Resources.SharedResource";

    /// <summary>同一命名空间与键不能重复。</summary>
    [Fact]
    public void Definitions_AreUnique()
    {
        var duplicates = TenantSettingCatalog.Definitions
            .GroupBy(x => (x.Namespace.ToLowerInvariant(), x.Key.ToLowerInvariant()))
            .Where(g => g.Count() > 1)
            .Select(g => $"{g.Key.Item1}.{g.Key.Item2}")
            .ToList();
        Assert.Empty(duplicates);
    }

    /// <summary>每个设置项在中英文资源里都有名称与说明。</summary>
    [Theory]
    [InlineData("en")]
    [InlineData("zh-Hans")]
    public void EveryDefinition_HasLocalizedText(string culture)
    {
        var manager = new ResourceManager(ResourceBaseName, typeof(SharedResource).Assembly);
        var info = CultureInfo.GetCultureInfo(culture);
        foreach (var definition in TenantSettingCatalog.Definitions)
        {
            Assert.False(string.IsNullOrWhiteSpace(manager.GetString(definition.DisplayNameKey, info)), definition.DisplayNameKey);
            Assert.False(string.IsNullOrWhiteSpace(manager.GetString(definition.DescriptionKey, info)), definition.DescriptionKey);
        }
    }
}
