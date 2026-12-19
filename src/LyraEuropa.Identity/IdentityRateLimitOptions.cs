namespace LyraEuropa.Identity;

/// <summary>
/// Rate limiting of sign-in, second factor, registration, forgotten password and confirmation resend, per endpoint and remote IP address.
/// Behind a reverse proxy, configure the forwarded headers middleware so the remote address is the client's.
/// </summary>
public sealed class IdentityRateLimitOptions
{
    /// <summary>True to limit the sensitive endpoints. Default: true.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Requests allowed per window, per endpoint and address. Default: 10.</summary>
    public int PermitLimit { get; set; } = 10;

    /// <summary>Length of the window. Default: 1 minute.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);
}
