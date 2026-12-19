namespace abcsxl.identity.Application.Common;

/// <summary>分页查询结果。</summary>
public sealed class PagedResult<T>
{
    /// <summary>当前页数据。</summary>
    public IReadOnlyList<T> Items { get; init; } = Array.Empty<T>();

    /// <summary>当前页码（从 1 开始）。</summary>
    public int Page { get; init; }

    /// <summary>每页条数。</summary>
    public int PageSize { get; init; }

    /// <summary>总条数。</summary>
    public int Total { get; init; }

    /// <summary>总页数。</summary>
    public int TotalPages => PageSize <= 0 ? 0 : (int)Math.Ceiling(Total / (double)PageSize);
}

/// <summary>分页参数归一化。</summary>
public static class Paging
{
    /// <summary>允许的最大每页条数（与既有接口单次上限保持一致）。</summary>
    public const int MaxPageSize = 200;

    /// <summary>归一化页码与每页条数。</summary>
    public static (int Page, int PageSize) Normalize(int page, int pageSize)
        => (page < 1 ? 1 : page, pageSize < 1 ? 20 : Math.Min(pageSize, MaxPageSize));
}
