namespace LyraEuropa.Identity.Blazor;

/// <summary>Values of the ARIA state attributes, which are the strings "true" and "false", never empty or absent.</summary>
internal static class Aria
{
    /// <summary>
    /// The value of <c>aria-busy</c>. A bound boolean renders an empty attribute when true, which assistive technologies
    /// read as false, and no attribute at all when false.
    /// </summary>
    /// <param name="busy">True while the element waits for a call.</param>
    internal static string Busy(bool busy) => busy ? "true" : "false";
}
