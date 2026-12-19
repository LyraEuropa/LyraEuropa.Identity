namespace LyraEuropa.Identity.Contracts;

/// <summary>One impersonation, as the audit trail shows it.</summary>
/// <param name="Id">Identifier of the impersonation.</param>
/// <param name="ActorUserId">The user who viewed the application as another one.</param>
/// <param name="ActorEmail">E-mail address of the actor when the impersonation started.</param>
/// <param name="TargetUserId">The user viewed as.</param>
/// <param name="TargetEmail">E-mail address of the target when the impersonation started.</param>
/// <param name="OrganizationId">Organization named at the start, or null.</param>
/// <param name="Reason">Reason given at the start.</param>
/// <param name="IpAddress">
/// Remote address of the start request as the host saw it, or null: unknown, or hidden from an organization manager when an administrator
/// started the impersonation.
/// </param>
/// <param name="StartedAt">Start.</param>
/// <param name="ExpiresAt">When it ends on its own.</param>
/// <param name="EndedAt">When it ended, null while it runs.</param>
/// <param name="EndReason">Why it ended (<see cref="ImpersonationEndReasons"/>), null while it runs.</param>
public sealed record ImpersonationRecord(
    Guid Id,
    Guid ActorUserId,
    string ActorEmail,
    Guid TargetUserId,
    string TargetEmail,
    Guid? OrganizationId,
    string Reason,
    string? IpAddress,
    DateTimeOffset StartedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? EndedAt,
    string? EndReason);
