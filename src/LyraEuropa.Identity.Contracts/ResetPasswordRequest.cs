namespace LyraEuropa.Identity.Contracts;

/// <summary>Sets a new password with the token received by e-mail.</summary>
/// <param name="Token">Token from the reset link.</param>
/// <param name="NewPassword">New password.</param>
public sealed record ResetPasswordRequest(string Token, string NewPassword);
