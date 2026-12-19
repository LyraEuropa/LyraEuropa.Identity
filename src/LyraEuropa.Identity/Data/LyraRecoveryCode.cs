namespace LyraEuropa.Identity.Data;

/// <summary>One two-factor recovery code, stored only as a hash, usable once.</summary>
public sealed class LyraRecoveryCode
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Owner of the code.</summary>
    public Guid UserId { get; set; }

    /// <summary>HMAC-SHA256 of the user identifier and the normalized code, keyed with <see cref="LyraUser.RecoveryCodeKey"/>, hexadecimal.</summary>
    public string CodeHash { get; set; } = string.Empty;

    /// <summary>Date (UTC) the code was used, null while unused.</summary>
    public DateTime? UsedAt { get; set; }
}
