namespace LyraEuropa.Identity.Internal;

/// <summary>Tokens of a freshly opened or refreshed session. The refresh token only ever travels in the cookie.</summary>
internal sealed record IssuedSession(string AccessToken, DateTimeOffset AccessTokenExpiresAt, string RefreshToken, DateTimeOffset RefreshTokenExpiresAt);
