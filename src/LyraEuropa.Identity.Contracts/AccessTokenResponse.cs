namespace LyraEuropa.Identity.Contracts;

/// <summary>A new access token, returned by the refresh endpoint.</summary>
/// <param name="AccessToken">Access token to send as a bearer token.</param>
/// <param name="ExpiresAt">Expiry of the access token.</param>
public sealed record AccessTokenResponse(string AccessToken, DateTimeOffset ExpiresAt);
