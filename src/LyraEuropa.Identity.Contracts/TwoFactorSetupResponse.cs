namespace LyraEuropa.Identity.Contracts;

/// <summary>Secret to enter in an authenticator application.</summary>
/// <param name="SharedKey">Base32 secret, grouped for manual entry.</param>
/// <param name="AuthenticatorUri">otpauth URI, to show as a QR code.</param>
public sealed record TwoFactorSetupResponse(string SharedKey, string AuthenticatorUri);
