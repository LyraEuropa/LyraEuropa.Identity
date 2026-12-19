namespace LyraEuropa.Identity.Contracts;

/// <summary>Values of <see cref="ImpersonationRecord.EndReason"/>.</summary>
public static class ImpersonationEndReasons
{
    /// <summary>The actor stopped it.</summary>
    public const string Stopped = "stopped";

    /// <summary>The actor signed out.</summary>
    public const string SignedOut = "signed_out";

    /// <summary>Its duration ran out.</summary>
    public const string Expired = "expired";

    /// <summary>The actor's session ended (revoked, a copied refresh token, a password change, a disabled account).</summary>
    public const string SessionEnded = "session_ended";

    /// <summary>
    /// The rules no longer allow it, checked again at each token renewal: the actor lost the right, the target gained privileges, was
    /// disabled or deleted.
    /// </summary>
    public const string NoLongerAllowed = "no_longer_allowed";

    /// <summary>Another impersonation started from the same session at the same moment and replaced it.</summary>
    public const string Replaced = "replaced";

    /// <summary>The host turned impersonation off (<c>Impersonation.Enabled = false</c>) while it ran; written at the next renewal.</summary>
    public const string Disabled = "disabled";
}
