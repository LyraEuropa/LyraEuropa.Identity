using AngleSharp.Dom;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>Asserts what a busy button tells sighted users (disabled) and assistive technologies (aria-busy).</summary>
internal static class BusyButton
{
    /// <summary>While its call is in flight, the button is disabled and announced as busy.</summary>
    internal static void AssertBusy(IElement button)
    {
        Assert.True(button.HasAttribute("disabled"));
        Assert.Equal("true", button.GetAttribute("aria-busy"));
    }

    /// <summary>At rest, the button is enabled and announced as not busy.</summary>
    internal static void AssertIdle(IElement button)
    {
        Assert.False(button.HasAttribute("disabled"));
        Assert.Equal("false", button.GetAttribute("aria-busy"));
    }
}
