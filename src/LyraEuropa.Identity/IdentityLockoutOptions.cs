namespace LyraEuropa.Identity;

/// <summary>Lockout after failed sign-in attempts (password or second factor).</summary>
public sealed class IdentityLockoutOptions
{
    /// <summary>Failed attempts that lock the account. Default: 5.</summary>
    public int MaxFailedAttempts { get; set; } = 5;

    /// <summary>How long a locked account stays locked. Default: 15 minutes.</summary>
    public TimeSpan Duration { get; set; } = TimeSpan.FromMinutes(15);
}
