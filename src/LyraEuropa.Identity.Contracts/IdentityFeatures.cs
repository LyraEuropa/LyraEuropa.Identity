namespace LyraEuropa.Identity.Contracts;

/// <summary>What the server offers, so the client shows only what works.</summary>
/// <param name="RegistrationOpen">True when anyone can create an account.</param>
/// <param name="EmailConfirmationRequired">True when an account must confirm its address before signing in.</param>
/// <param name="PasswordResetAvailable">True when an e-mail sender is registered, so reset links can be sent.</param>
/// <param name="OrganizationsEnabled">True when users belong to organizations.</param>
/// <param name="AuthorizationMode">How access rights are decided.</param>
/// <param name="TwoFactorAvailable">True when users can turn an authenticator on.</param>
/// <param name="MinimumPasswordLength">Minimum number of characters of a password.</param>
/// <param name="ImpersonationEnabled">
/// True when administrators can view the application as another user; organization managers can too only when
/// <see cref="ImpersonationByOrganizationManagers"/> is true.
/// </param>
public sealed record IdentityFeatures(
    bool RegistrationOpen,
    bool EmailConfirmationRequired,
    bool PasswordResetAvailable,
    bool OrganizationsEnabled,
    IdentityAuthorizationMode AuthorizationMode,
    bool TwoFactorAvailable,
    int MinimumPasswordLength,
    bool ImpersonationEnabled = false)
{
    /// <summary>
    /// True when, impersonation being on, organization managers can also view the application as the members of the organizations they
    /// manage. False by default: only administrators of the whole application can.
    /// </summary>
    public bool ImpersonationByOrganizationManagers { get; init; }
}
