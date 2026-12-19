using Microsoft.AspNetCore.Components.Authorization;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Authentication state built from the access token of <see cref="IdentitySession"/>.</summary>
public sealed class IdentityAuthenticationStateProvider : AuthenticationStateProvider, IDisposable
{
    private readonly IdentitySession _session;

    /// <summary>Creates the provider and follows the session.</summary>
    /// <param name="session">The session.</param>
    public IdentityAuthenticationStateProvider(IdentitySession session)
    {
        _session = session;
        _session.Changed += OnSessionChanged;
    }

    /// <inheritdoc />
    public override Task<AuthenticationState> GetAuthenticationStateAsync() => BuildStateAsync();

    /// <inheritdoc />
    public void Dispose() => _session.Changed -= OnSessionChanged;

    private async Task<AuthenticationState> BuildStateAsync()
    {
        string? token;
        try
        {
            token = await _session.GetAccessTokenAsync().ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            // The server cannot be reached to renew the token: the user is shown as signed out until it answers again.
            token = null;
        }

        return new AuthenticationState(AccessTokenClaims.ToPrincipal(token));
    }

    private void OnSessionChanged() => NotifyAuthenticationStateChanged(BuildStateAsync());
}
