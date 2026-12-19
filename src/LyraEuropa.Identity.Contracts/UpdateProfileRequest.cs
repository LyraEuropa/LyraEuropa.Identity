namespace LyraEuropa.Identity.Contracts;

/// <summary>Changes the display name of the signed-in user.</summary>
/// <param name="DisplayName">New display name.</param>
public sealed record UpdateProfileRequest(string DisplayName);
