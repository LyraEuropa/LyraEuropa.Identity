namespace LyraEuropa.Identity.Contracts;

/// <summary>The signed-in user.</summary>
/// <param name="Id">User identifier.</param>
/// <param name="Email">E-mail address.</param>
/// <param name="DisplayName">Display name.</param>
/// <param name="EmailConfirmed">True once the address is confirmed.</param>
/// <param name="TwoFactorEnabled">True when an authenticator is required at sign-in.</param>
/// <param name="IsAdministrator">True for an administrator of the whole application.</param>
/// <param name="Organizations">Organizations the user belongs to; empty when organizations are disabled.</param>
public sealed record UserProfile(Guid Id, string Email, string DisplayName, bool EmailConfirmed, bool TwoFactorEnabled, bool IsAdministrator, IReadOnlyList<OrganizationMembership> Organizations);
