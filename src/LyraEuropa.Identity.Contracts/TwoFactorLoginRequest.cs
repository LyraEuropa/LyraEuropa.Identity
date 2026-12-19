namespace LyraEuropa.Identity.Contracts;

/// <summary>Completes a sign-in with an authenticator code or a recovery code.</summary>
/// <param name="TwoFactorToken">Token returned by the password step.</param>
/// <param name="Code">Six-digit authenticator code, or one unused recovery code.</param>
public sealed record TwoFactorLoginRequest(string TwoFactorToken, string Code);
