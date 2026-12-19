namespace LyraEuropa.Identity.Contracts;

/// <summary>Signs in with an e-mail address and a password.</summary>
/// <param name="Email">E-mail address of the account.</param>
/// <param name="Password">Password of the account.</param>
public sealed record LoginRequest(string Email, string Password);
