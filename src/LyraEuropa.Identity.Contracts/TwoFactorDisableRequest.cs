namespace LyraEuropa.Identity.Contracts;

/// <summary>Turns the authenticator off.</summary>
/// <param name="Password">Current password, asked again before the protection is removed.</param>
public sealed record TwoFactorDisableRequest(string Password);
