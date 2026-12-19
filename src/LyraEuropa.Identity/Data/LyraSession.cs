namespace LyraEuropa.Identity.Data;

/// <summary>A signed-in session: the family of refresh tokens issued from one sign-in.</summary>
public sealed class LyraSession
{
    /// <summary>Session identifier, carried by the access token as the <c>sid</c> claim.</summary>
    public Guid Id { get; set; }

    /// <summary>Owner of the session.</summary>
    public Guid UserId { get; set; }

    /// <summary>Sign-in date (UTC).</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Date (UTC) after which the session ends whatever its activity.</summary>
    public DateTime AbsoluteExpiresAt { get; set; }

    /// <summary>Date (UTC) the session was closed or revoked, null while active.</summary>
    public DateTime? RevokedAt { get; set; }
}
