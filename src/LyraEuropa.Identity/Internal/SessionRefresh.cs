namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Outcome of a refresh: a new access token and, when a new refresh token was issued, the rotated session to write in the cookie.
/// <see cref="Rotated"/> is null only for a request within the reuse grace that ran at the same moment as another request with the same
/// token (its exchange or another retry): the cookie is then left to the answer of that other request.
/// </summary>
internal sealed record SessionRefresh(string AccessToken, DateTimeOffset AccessTokenExpiresAt, IssuedSession? Rotated);
