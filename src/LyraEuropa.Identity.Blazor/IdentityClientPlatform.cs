namespace LyraEuropa.Identity.Blazor;

/// <summary>
/// Refuses the identity client outside a browser. The session is a singleton that holds one user's access token: in a
/// server process (Blazor Server, server prerendering) it would be shared by every user of that process.
/// </summary>
internal static class IdentityClientPlatform
{
    /// <summary>Set by the test assembly only, which runs the client outside a browser on purpose.</summary>
    internal static bool AllowOutsideBrowserForTests { get; set; }

    internal static void EnsureBrowser(bool isBrowser)
    {
        if (!isBrowser)
        {
            throw new PlatformNotSupportedException(
                "The identity client runs in Blazor WebAssembly only: its session holds one user's access token and would be shared by every user of a server process.");
        }
    }

    internal static bool IsBrowser() => OperatingSystem.IsBrowser() || AllowOutsideBrowserForTests;
}
