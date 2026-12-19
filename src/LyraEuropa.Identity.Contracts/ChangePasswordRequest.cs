namespace LyraEuropa.Identity.Contracts;

/// <summary>Changes the password of the signed-in user.</summary>
/// <param name="CurrentPassword">Current password.</param>
/// <param name="NewPassword">New password.</param>
public sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword);
