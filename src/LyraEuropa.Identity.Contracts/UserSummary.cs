namespace LyraEuropa.Identity.Contracts;

/// <summary>One user, as listed to an administrator.</summary>
/// <param name="Id">User identifier.</param>
/// <param name="Email">E-mail address.</param>
/// <param name="DisplayName">Display name.</param>
/// <param name="EmailConfirmed">True once the address is confirmed.</param>
/// <param name="IsDisabled">True when the account can no longer sign in.</param>
/// <param name="IsAdministrator">True for an administrator of the whole application.</param>
/// <param name="TwoFactorEnabled">True when an authenticator is required at sign-in.</param>
/// <param name="CreatedAt">Creation date.</param>
/// <param name="LastLoginAt">Last successful sign-in, null if never.</param>
public sealed record UserSummary(Guid Id, string Email, string DisplayName, bool EmailConfirmed, bool IsDisabled, bool IsAdministrator, bool TwoFactorEnabled, DateTimeOffset CreatedAt, DateTimeOffset? LastLoginAt);
