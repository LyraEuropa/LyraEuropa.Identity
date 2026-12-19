using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Internal;

/// <summary>Deletes sessions, refresh tokens and user tokens that ended longer ago than the retention.</summary>
internal sealed class SessionCleaner(IdentityDb db, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    public async Task<int> CleanAsync(CancellationToken cancellationToken)
    {
        var cutoff = time.GetUtcNow().UtcDateTime - options.Value.Sessions.Retention;
        var endedSessions = db.Sessions.Where(session => (session.RevokedAt != null && session.RevokedAt < cutoff) || session.AbsoluteExpiresAt < cutoff)
            .Select(session => session.Id);
        var deleted = await db.RefreshTokens
            .Where(token => token.ExpiresAt < cutoff || (token.UsedAt != null && token.UsedAt < cutoff) || endedSessions.Contains(token.SessionId))
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        deleted += await db.Sessions.Where(session => (session.RevokedAt != null && session.RevokedAt < cutoff) || session.AbsoluteExpiresAt < cutoff)
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        deleted += await db.UserTokens.Where(token => token.ExpiresAt < cutoff || (token.ConsumedAt != null && token.ConsumedAt < cutoff))
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return deleted;
    }
}
