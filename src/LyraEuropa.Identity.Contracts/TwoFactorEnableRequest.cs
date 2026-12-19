namespace LyraEuropa.Identity.Contracts;

/// <summary>Turns the authenticator on, proved by the current password and a first code.</summary>
/// <param name="Code">Six-digit code shown by the authenticator.</param>
/// <param name="CurrentPassword">Current password, asked again before the protection is turned on; a wrong one counts toward the lockout.</param>
public sealed record TwoFactorEnableRequest(string Code, string CurrentPassword);
