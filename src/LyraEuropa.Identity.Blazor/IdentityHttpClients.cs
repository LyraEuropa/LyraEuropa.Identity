namespace LyraEuropa.Identity.Blazor;

/// <summary>Names of the HTTP clients registered by <see cref="IdentityClientServiceCollectionExtensions.AddLyraIdentityClient"/>.</summary>
public static class IdentityHttpClients
{
    /// <summary>Client without bearer token, with browser credentials: sign-in, session renewal, sign-out, public routes.</summary>
    public const string Session = "LyraEuropa.Identity.Session";

    /// <summary>Client that adds the bearer token and the current organization: profile and administration routes.</summary>
    public const string Authorized = "LyraEuropa.Identity.Authorized";
}
