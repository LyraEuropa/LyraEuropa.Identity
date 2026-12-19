namespace LyraEuropa.Identity.Data;

/// <summary>
/// One impersonation and its audit record: who viewed the application as whom, from which session, why and for how long. The row is
/// kept when the session, the actor or the target is deleted (no foreign key), so the audit trail outlives them; only its end is written
/// after the start, once.
/// </summary>
public sealed class LyraImpersonation
{
    /// <summary>Identifier, carried by the access token as the <c>oe_imp</c> claim.</summary>
    public Guid Id { get; set; }

    /// <summary>Session of the actor the impersonation is bound to; it ends with that session.</summary>
    public Guid SessionId { get; set; }

    /// <summary>The real user.</summary>
    public Guid ActorUserId { get; set; }

    /// <summary>E-mail address of the actor at the start.</summary>
    public string ActorEmail { get; set; } = string.Empty;

    /// <summary>The user viewed as.</summary>
    public Guid TargetUserId { get; set; }

    /// <summary>E-mail address of the target at the start.</summary>
    public string TargetEmail { get; set; } = string.Empty;

    /// <summary>Organization named at the start, or null.</summary>
    public Guid? OrganizationId { get; set; }

    /// <summary>Reason given by the actor.</summary>
    public string Reason { get; set; } = string.Empty;

    /// <summary>Remote address of the start request as the host saw it, or null.</summary>
    public string? IpAddress { get; set; }

    /// <summary>
    /// True when the actor started it as an administrator of the whole application, decided at the start: an organization manager reading
    /// the audit trail does not see the remote address of such a record.
    /// </summary>
    public bool StartedByAdministrator { get; set; }

    /// <summary>Start (UTC).</summary>
    public DateTime StartedAt { get; set; }

    /// <summary>When the impersonation ends on its own (UTC).</summary>
    public DateTime ExpiresAt { get; set; }

    /// <summary>When it ended (UTC), null while it runs or until a renewal or the audit sees it expired.</summary>
    public DateTime? EndedAt { get; set; }

    /// <summary>Why it ended, one of the <c>ImpersonationEndReasons</c> values; null while it runs.</summary>
    public string? EndReason { get; set; }
}
