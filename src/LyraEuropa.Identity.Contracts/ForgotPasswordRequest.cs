namespace LyraEuropa.Identity.Contracts;

/// <summary>Asks for a password reset link. The answer never says whether the address exists.</summary>
/// <param name="Email">E-mail address of the account.</param>
public sealed record ForgotPasswordRequest(string Email);
