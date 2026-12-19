namespace LyraEuropa.Identity.Contracts;

/// <summary>Outcome of a successful password check: either an access token, or a second step to complete.</summary>
/// <param name="AccessToken">Access token, null when <paramref name="RequiresTwoFactor"/> is true.</param>
/// <param name="AccessTokenExpiresAt">Expiry of the access token, null when a second step is required.</param>
/// <param name="RequiresTwoFactor">True when the account requires an authenticator code before the session opens.</param>
/// <param name="TwoFactorToken">Short-lived token to send back with the code, null when no second step is required.</param>
public sealed record LoginResult(string? AccessToken, DateTimeOffset? AccessTokenExpiresAt, bool RequiresTwoFactor, string? TwoFactorToken);
