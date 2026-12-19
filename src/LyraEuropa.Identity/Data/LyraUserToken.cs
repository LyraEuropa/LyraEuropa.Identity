namespace LyraEuropa.Identity.Data;

/// <summary>A single-use, expiring token sent to a user (reset link, confirmation link, second sign-in step), stored only as a hash.</summary>
public sealed class LyraUserToken
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>User the token was issued to.</summary>
    public Guid UserId { get; set; }

    /// <summary>What the token proves.</summary>
    public IdentityTokenPurpose Purpose { get; set; }

    /// <summary>SHA-256 of the token, hexadecimal.</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Issue date (UTC).</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Expiry (UTC).</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>Date (UTC) the token was used, null while unused.</summary>
    public DateTime? ConsumedAt { get; set; }
}
