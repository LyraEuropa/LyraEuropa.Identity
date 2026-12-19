namespace LyraEuropa.Identity.Contracts;

/// <summary>
/// Confirms an e-mail address with the token received by e-mail and the password of the account. The password is required: a link
/// alone would let someone who registered another person's address with their own password have it confirmed by its owner.
/// </summary>
/// <param name="Token">Token from the confirmation link.</param>
/// <param name="Password">Password of the account the link was sent for.</param>
public sealed record ConfirmEmailRequest(string Token, string Password);
