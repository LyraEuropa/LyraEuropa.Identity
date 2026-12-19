namespace LyraEuropa.Identity;

/// <summary>Authenticator (TOTP, RFC 6238) second factor.</summary>
public sealed class IdentityTwoFactorOptions
{
    /// <summary>True when users can turn an authenticator on. Default: true.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Name shown in the authenticator application. Default: <c>LyraEuropa.Identity</c>.</summary>
    public string Issuer { get; set; } = "LyraEuropa.Identity";

    /// <summary>Time allowed between the password step and the code step. Default: 5 minutes.</summary>
    public TimeSpan LoginTokenLifetime { get; set; } = TimeSpan.FromMinutes(5);
}
