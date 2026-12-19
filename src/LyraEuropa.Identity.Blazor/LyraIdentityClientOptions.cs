using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Settings of the identity client.</summary>
public sealed class LyraIdentityClientOptions
{
    /// <summary>Address of the server that hosts the identity API. Required.</summary>
    public Uri? ApiBaseAddress { get; set; }

    /// <summary>Prefix of the identity routes on the server.</summary>
    public string RoutePrefix { get; set; } = IdentityRoutes.DefaultPrefix;

    /// <summary>How long before its expiry the access token is renewed.</summary>
    public TimeSpan RenewBeforeExpiry { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Up to how much earlier than <see cref="RenewBeforeExpiry"/> the renewal may start, chosen at random for each token,
    /// so several tabs of the same browser do not renew at the same instant.
    /// </summary>
    public TimeSpan RenewalJitter { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Other origins (scheme, host and port) that may receive the access token. The origin of
    /// <see cref="ApiBaseAddress"/> is always trusted; any other address gets no token and no organization header.
    /// </summary>
    public IList<Uri> TrustedOrigins { get; } = [];

    /// <summary>Page the navigation guard sends an anonymous user to.</summary>
    public string LoginPath { get; set; } = IdentityPagePaths.Login;

    /// <summary>Page shown after a successful sign-in when no local return address is given.</summary>
    public string HomePath { get; set; } = "/";

    internal bool IsTrusted(Uri? address)
    {
        if (address is null || !address.IsAbsoluteUri)
        {
            return false;
        }

        return SameOrigin(ApiBaseAddress, address) || TrustedOrigins.Any(origin => SameOrigin(origin, address));
    }

    private static bool SameOrigin(Uri? origin, Uri address) =>
        origin is { IsAbsoluteUri: true }
        && string.Equals(origin.Scheme, address.Scheme, StringComparison.OrdinalIgnoreCase)
        && string.Equals(origin.Host, address.Host, StringComparison.OrdinalIgnoreCase)
        && origin.Port == address.Port;

    internal Uri RouteUri(string route)
    {
        if (ApiBaseAddress is null)
        {
            throw new InvalidOperationException("LyraIdentityClientOptions.ApiBaseAddress is required.");
        }

        return new Uri(ApiBaseAddress, $"{RoutePrefix.TrimEnd('/')}/{route}");
    }
}
