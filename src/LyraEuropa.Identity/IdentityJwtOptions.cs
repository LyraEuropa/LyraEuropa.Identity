namespace LyraEuropa.Identity;

/// <summary>Access token signing and validation (HMAC SHA-256).</summary>
public sealed class IdentityJwtOptions
{
    /// <summary>Minimum length, in UTF-8 bytes, of <see cref="SigningKey"/>.</summary>
    public const int MinimumSigningKeyBytes = 32;

    /// <summary>Issuer written in and required from every access token.</summary>
    public string Issuer { get; set; } = "OmniEurope.Identity";

    /// <summary>Audience written in and required from every access token.</summary>
    public string Audience { get; set; } = "OmniEurope.Identity";

    /// <summary>Secret signing key, at least 32 UTF-8 bytes; the host refuses to start without it. Keep it out of source control.</summary>
    public string? SigningKey { get; set; }

    /// <summary>Lifetime of an access token. Default: 15 minutes.</summary>
    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Tolerated clock difference when checking expiry. Default: 30 seconds.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);
}
