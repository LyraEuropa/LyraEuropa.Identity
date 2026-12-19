namespace LyraEuropa.Identity;

/// <summary>Viewing the application as another user (impersonation), for support.</summary>
public sealed class IdentityImpersonationOptions
{
    /// <summary>Longest accepted <see cref="Duration"/>.</summary>
    public static TimeSpan MaximumDuration { get; } = TimeSpan.FromHours(8);

    /// <summary>
    /// True when an administrator of the whole application can view the application as another user. Organization managers can too only
    /// when <see cref="AllowOrganizationManagers"/> is also on. Default: false.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// True when, with <see cref="Enabled"/> on, a member who manages an organization can also view the application as another member of
    /// that organization, within the limits of the organizations it manages and of the rights it holds. Default: false, so only
    /// administrators of the whole application can: any user can create an organization and add an existing account to it by e-mail,
    /// so turn this on only when organizations and their members are created or vetted by the application itself. Turning it off (and
    /// restarting the host) refuses at once the impersonation tokens of the impersonations an organization manager started, and the next
    /// renewal ends them.
    /// </summary>
    public bool AllowOrganizationManagers { get; set; }

    /// <summary>
    /// How long an impersonation lasts before it ends on its own, never beyond the end of the session it started from. Between one minute
    /// and <see cref="MaximumDuration"/>. Default: 30 minutes.
    /// </summary>
    public TimeSpan Duration { get; set; } = TimeSpan.FromMinutes(30);
}
