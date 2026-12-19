namespace LyraEuropa.Identity.Contracts;

/// <summary>One page of a list.</summary>
/// <typeparam name="T">Item type.</typeparam>
/// <param name="Items">Items of the page.</param>
/// <param name="Total">Number of items over all pages.</param>
public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Total);
