namespace LyraEuropa.Identity.Contracts;

/// <summary>Asks for a new confirmation link. The answer never says whether the address exists.</summary>
/// <param name="Email">E-mail address of the account.</param>
public sealed record ResendConfirmationRequest(string Email);
