namespace LyraEuropa.Identity.Blazor;

/// <summary>Keeps a return address only when it stays on this application, so a crafted link cannot send the user elsewhere.</summary>
public static class LocalReturnUrl
{
    /// <summary>Returns <paramref name="returnUrl"/> when it is a local path, otherwise <paramref name="fallback"/>.</summary>
    /// <param name="returnUrl">Address received in the query string.</param>
    /// <param name="fallback">Address used when the received one is missing or not local.</param>
    public static string OrFallback(string? returnUrl, string fallback)
    {
        if (string.IsNullOrEmpty(returnUrl) || returnUrl[0] != '/')
        {
            return fallback;
        }

        // Browsers read a path that starts with two slashes, or a slash and a backslash, as another host.
        if (returnUrl.Length > 1 && (returnUrl[1] == '/' || returnUrl[1] == '\\'))
        {
            return fallback;
        }

        return returnUrl.Any(char.IsControl) ? fallback : returnUrl;
    }
}
