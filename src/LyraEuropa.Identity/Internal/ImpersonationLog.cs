using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Writes the end of impersonations. An end is written once, and only on a running row: a row already ended keeps its first end, and a
/// row whose duration ran out stays as it is (the audit trail reads it as expired at its expiry), so nothing rewrites what happened.
/// </summary>
internal sealed class ImpersonationLog(IdentityDb db, TimeProvider time)
{
    /// <summary>Running impersonations of one session: not ended and not expired.</summary>
    public IQueryable<LyraImpersonation> Running(Guid sessionId)
    {
        var now = UtcNow();
        return db.Impersonations.Where(impersonation => impersonation.SessionId == sessionId && impersonation.EndedAt == null && impersonation.ExpiresAt > now);
    }

    public Task<int> EndAsync(Guid impersonationId, string reason, CancellationToken cancellationToken) =>
        End(db.Impersonations.Where(impersonation => impersonation.Id == impersonationId), reason, cancellationToken);

    public Task<int> EndForSessionAsync(Guid sessionId, string reason, CancellationToken cancellationToken) =>
        End(db.Impersonations.Where(impersonation => impersonation.SessionId == sessionId), reason, cancellationToken);

    /// <summary>Ends the impersonations every session of the actor started, but the one of <paramref name="exceptSessionId"/>.</summary>
    public Task<int> EndForActorAsync(Guid actorId, Guid? exceptSessionId, string reason, CancellationToken cancellationToken) =>
        End(db.Impersonations.Where(impersonation => impersonation.ActorUserId == actorId && impersonation.SessionId != exceptSessionId), reason, cancellationToken);

    private Task<int> End(IQueryable<LyraImpersonation> rows, string reason, CancellationToken cancellationToken)
    {
        DateTime? now = UtcNow();
        string? endReason = reason;
        return rows.Where(impersonation => impersonation.EndedAt == null && impersonation.ExpiresAt > now)
            .ExecuteUpdateAsync(setters => setters.SetProperty(impersonation => impersonation.EndedAt, now).SetProperty(impersonation => impersonation.EndReason, endReason), cancellationToken);
    }

    private DateTime UtcNow() => time.GetUtcNow().UtcDateTime;
}
