namespace LyraEuropa.Identity.Contracts;

/// <summary>Recovery codes, shown once. Each code can be used once instead of an authenticator code.</summary>
/// <param name="Codes">The codes.</param>
public sealed record RecoveryCodesResponse(IReadOnlyList<string> Codes);
