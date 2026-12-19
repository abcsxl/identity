using abcsxl.identity.Application.Common;
using Xunit;

namespace Identity.Tests;

/// <summary>分页参数归一化。</summary>
public class PagingTests
{
    /// <summary>页码与每页条数按边界归一化。</summary>
    [Theory]
    [InlineData(0, 0, 1, 20)]
    [InlineData(-5, 500, 1, 200)]
    [InlineData(3, 50, 3, 50)]
    [InlineData(1, -1, 1, 20)]
    public void Normalize_ClampsToValidRange(int page, int size, int expectedPage, int expectedSize)
    {
        var (actualPage, actualSize) = Paging.Normalize(page, size);
        Assert.Equal(expectedPage, actualPage);
        Assert.Equal(expectedSize, actualSize);
    }
}
