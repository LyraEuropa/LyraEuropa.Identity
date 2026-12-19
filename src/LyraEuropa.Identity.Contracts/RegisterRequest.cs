namespace LyraEuropa.Identity.Contracts;

/// <summary>Creates an account.</summary>
/// <param name="Email">E-mail address, used to sign in.</param>
/// <param name="Password">Password chosen by the user.</param>
/// <param name="DisplayName">Name shown to other users.</param>
public sealed record RegisterRequest(string Email, string Password, string DisplayName);
