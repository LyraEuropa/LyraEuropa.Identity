using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Opens, rotates and closes sessions. A refresh token is exchanged once. Presented again within
/// <see cref="IdentitySessionOptions.ReuseGrace"/> while its successor is still unused, it gets a new access token and, after a lost
/// response, a new refresh token that replaces the unused successor, which can no longer be used; a request that ran at the same moment
/// as the exchange only gets an access token. Any other second use revokes the whole session. A session that ends also ends the
/// impersonation it runs; while one runs, every access token of the session describes the target (see <see cref="SessionAccessTokens"/>).
/// </summary>
internal sealed class SessionService(
    IdentityDb db, SessionAccessTokens accessTokens, ImpersonationLog impersonations, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    public async Task<IssuedSession> OpenAsync(LyraUser user, CancellationToken cancellationToken)
    {
        var now = UtcNow();
        var session = new LyraSession
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            CreatedAt = now,
            AbsoluteExpiresAt = now + options.Value.Sessions.AbsoluteLifetime,
        };
        db.Sessions.Add(session);
        var (token, refreshToken) = AddRefreshToken(session, now);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return await IssueAsync(user, session.Id, refreshToken, token.ExpiresAt, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<SessionRefresh>> RefreshAsync(string refreshToken, CancellationToken cancellationToken)
    {
        var hash = SecureTokens.Hash(refreshToken);
        var found = await db.RefreshTokens.AsNoTracking()
            .Where(token => token.TokenHash == hash)
            .Join(db.Sessions.AsNoTracking(), token => token.SessionId, session => session.Id, (token, session) => new { Token = token, Session = session })
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (found is null)
        {
            return IdentityErrors.SessionExpired;
        }

        var now = UtcNow();
        var user = await ActiveUserAsync(found.Session, found.Token, now, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            await RevokeSessionAsync(found.Session.Id, ImpersonationEndReasons.SessionEnded, cancellationToken).ConfigureAwait(false);
            return IdentityErrors.SessionExpired;
        }

        var lostToConcurrentExchange = false;
        if (found.Token.UsedAt is null)
        {
            var rotated = await RotateAsync(user, found.Session, found.Token.Id, now, cancellationToken).ConfigureAwait(false);
            if (rotated is not null)
            {
                return new SessionRefresh(rotated.AccessToken, rotated.AccessTokenExpiresAt, rotated);
            }

            lostToConcurrentExchange = true;
        }

        // The token was exchanged already, by an earlier request or by a concurrent one that won the claim. A request that loaded it
        // unused ran at the same moment as the winner, whose answer sets the cookie: it only gets an access token. A request that
        // loaded it exchanged may come after a lost answer: its successor is replaced and the new token goes in the cookie.
        var successorId = await UnusedSuccessorWithinGraceAsync(found.Token.Id, now, cancellationToken).ConfigureAwait(false);
        if (successorId is not null)
        {
            var retried = lostToConcurrentExchange
                ? await AccessOnlyAsync(user, found.Session.Id, cancellationToken).ConfigureAwait(false)
                : await ReplaceSuccessorAsync(user, found.Session, found.Token.Id, successorId.Value, now, cancellationToken).ConfigureAwait(false);
            if (retried is not null)
            {
                return retried;
            }
        }

        // An exchanged token comes back too late or after its successor was used: it was copied. The whole family is revoked.
        await RevokeSessionAsync(found.Session.Id, ImpersonationEndReasons.SessionEnded, cancellationToken).ConfigureAwait(false);
        return IdentityErrors.SessionExpired;
    }

    public async Task CloseAsync(string? refreshToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(refreshToken))
        {
            return;
        }

        var hash = SecureTokens.Hash(refreshToken);
        var sessionId = await db.RefreshTokens.AsNoTracking().Where(token => token.TokenHash == hash)
            .Select(token => (Guid?)token.SessionId).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (sessionId is not null)
        {
            await RevokeSessionAsync(sessionId.Value, ImpersonationEndReasons.SignedOut, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task RevokeSessionAsync(Guid sessionId, string impersonationEndReason, CancellationToken cancellationToken)
    {
        DateTime? now = UtcNow();
        await db.Sessions.Where(session => session.Id == sessionId && session.RevokedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.RevokedAt, now), cancellationToken).ConfigureAwait(false);
        await impersonations.EndForSessionAsync(sessionId, impersonationEndReason, cancellationToken).ConfigureAwait(false);
    }

    public async Task RevokeAllAsync(Guid userId, Guid? exceptSessionId, CancellationToken cancellationToken)
    {
        DateTime? now = UtcNow();
        await db.Sessions
            .Where(session => session.UserId == userId && session.RevokedAt == null && session.Id != exceptSessionId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.RevokedAt, now), cancellationToken).ConfigureAwait(false);
        await impersonations.EndForActorAsync(userId, exceptSessionId, ImpersonationEndReasons.SessionEnded, cancellationToken).ConfigureAwait(false);
    }

    // The user of an open session whose token has not expired, or null when the session must end.
    private async Task<LyraUser?> ActiveUserAsync(LyraSession session, LyraRefreshToken token, DateTime now, CancellationToken cancellationToken)
    {
        var active = session.RevokedAt is null && session.AbsoluteExpiresAt > now && token.ExpiresAt > now;
        if (!active)
        {
            return null;
        }

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(candidate => candidate.Id == session.UserId, cancellationToken).ConfigureAwait(false);
        return user is null || user.IsDisabled ? null : user;
    }

    // The successor is saved before the claim, so a concurrent request that loses the claim finds it and gets the grace answer.
    private async Task<IssuedSession?> RotateAsync(LyraUser user, LyraSession session, Guid tokenId, DateTime now, CancellationToken cancellationToken)
    {
        var (successor, refreshToken) = AddRefreshToken(session, now);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        if (await ClaimAsync(tokenId, successor.Id, now, cancellationToken).ConfigureAwait(false))
        {
            return await IssueAsync(user, session.Id, refreshToken, successor.ExpiresAt, cancellationToken).ConfigureAwait(false);
        }

        // Another request exchanged the token first: this successor was never handed out.
        await DiscardAsync(successor, cancellationToken).ConfigureAwait(false);
        return null;
    }

    // Marks the token used only if nobody did it first, so two concurrent refreshes cannot both rotate it.
    private async Task<bool> ClaimAsync(Guid tokenId, Guid successorId, DateTime now, CancellationToken cancellationToken)
    {
        DateTime? usedAt = now;
        Guid? replacedBy = successorId;
        var claimed = await db.RefreshTokens.Where(token => token.Id == tokenId && token.UsedAt == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(token => token.UsedAt, usedAt).SetProperty(token => token.ReplacedByTokenId, replacedBy),
                cancellationToken)
            .ConfigureAwait(false);
        return claimed == 1;
    }

    // The successor of an exchanged token that came back within the grace, when that successor is still unused and valid; else null.
    private async Task<Guid?> UnusedSuccessorWithinGraceAsync(Guid tokenId, DateTime now, CancellationToken cancellationToken)
    {
        var grace = options.Value.Sessions.ReuseGrace;
        if (grace <= TimeSpan.Zero)
        {
            return null;
        }

        // One statement reads the token and its current successor together: a concurrent retry moves the token to a new successor before
        // it withdraws the old one, so a used successor read here was used by its holder, never by a retry.
        var pair = await db.RefreshTokens.AsNoTracking().Where(token => token.Id == tokenId)
            .Join(db.RefreshTokens.AsNoTracking(), token => token.ReplacedByTokenId, successor => (Guid?)successor.Id,
                (token, successor) => new { token.UsedAt, SuccessorId = successor.Id, SuccessorUsedAt = successor.UsedAt, SuccessorExpiresAt = successor.ExpiresAt })
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        var usable = pair is { UsedAt: { } usedAt, SuccessorUsedAt: null } && now - usedAt <= grace && pair.SuccessorExpiresAt > now;
        return usable ? pair!.SuccessorId : null;
    }

    // An exchanged token came back within the grace while its successor is unused: the response that carried the successor may never
    // have arrived, so the browser still holds the exchanged token. The successor is replaced by a new token written in the cookie, so the
    // browser holds a live token again, and the session never has more than one live token:
    // 1. the presented token is moved to the new successor, only if it still points to the one read (two retries of the same token
    //    cannot both move it; the one that loses gets an access token and leaves the cookie to the winner, whose answer sets it);
    // 2. the old successor is withdrawn (marked used, replaced by nothing) only if still unused, so presenting it later revokes the
    //    session; when it was used meanwhile, the presented token is a copy and the caller revokes the session.
    // Null when the session must be revoked.
    private async Task<SessionRefresh?> ReplaceSuccessorAsync(
        LyraUser user, LyraSession session, Guid tokenId, Guid successorId, DateTime now, CancellationToken cancellationToken)
    {
        var (replacement, refreshToken) = AddRefreshToken(session, now);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        Guid? expected = successorId;
        Guid? replacedBy = replacement.Id;
        var moved = await db.RefreshTokens.Where(token => token.Id == tokenId && token.ReplacedByTokenId == expected)
            .ExecuteUpdateAsync(setters => setters.SetProperty(token => token.ReplacedByTokenId, replacedBy), cancellationToken)
            .ConfigureAwait(false);
        if (moved != 1)
        {
            await DiscardAsync(replacement, cancellationToken).ConfigureAwait(false);
            return await AccessOnlyAsync(user, session.Id, cancellationToken).ConfigureAwait(false);
        }

        if (!await WithdrawAsync(successorId, now, cancellationToken).ConfigureAwait(false))
        {
            await DiscardAsync(replacement, cancellationToken).ConfigureAwait(false);
            return null;
        }

        var issued = await IssueAsync(user, session.Id, refreshToken, replacement.ExpiresAt, cancellationToken).ConfigureAwait(false);
        return new SessionRefresh(issued.AccessToken, issued.AccessTokenExpiresAt, issued);
    }

    // Marks an unused token used without a successor, if nobody used it first; true when this call did.
    private async Task<bool> WithdrawAsync(Guid tokenId, DateTime now, CancellationToken cancellationToken)
    {
        DateTime? usedAt = now;
        var withdrawn = await db.RefreshTokens.Where(token => token.Id == tokenId && token.UsedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(token => token.UsedAt, usedAt), cancellationToken)
            .ConfigureAwait(false);
        return withdrawn == 1;
    }

    // An access token without a new refresh token: the cookie is left to the concurrent request that issued one.
    private async Task<SessionRefresh> AccessOnlyAsync(LyraUser user, Guid sessionId, CancellationToken cancellationToken)
    {
        var (accessToken, accessExpiresAt) = await accessTokens.IssueAsync(user, sessionId, cancellationToken).ConfigureAwait(false);
        return new SessionRefresh(accessToken, accessExpiresAt, null);
    }

    // Deletes a token that was saved but never handed out.
    private async Task DiscardAsync(LyraRefreshToken token, CancellationToken cancellationToken)
    {
        db.Detach(token);
        await db.RefreshTokens.Where(candidate => candidate.Id == token.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
    }

    private (LyraRefreshToken Token, string RefreshToken) AddRefreshToken(LyraSession session, DateTime now)
    {
        var refreshToken = SecureTokens.Create();
        var idleExpiry = now + options.Value.Sessions.IdleTimeout;
        var token = new LyraRefreshToken
        {
            Id = Guid.NewGuid(),
            SessionId = session.Id,
            TokenHash = SecureTokens.Hash(refreshToken),
            CreatedAt = now,
            ExpiresAt = idleExpiry < session.AbsoluteExpiresAt ? idleExpiry : session.AbsoluteExpiresAt,
        };
        db.RefreshTokens.Add(token);
        return (token, refreshToken);
    }

    private async Task<IssuedSession> IssueAsync(LyraUser user, Guid sessionId, string refreshToken, DateTime refreshExpiresAt, CancellationToken cancellationToken)
    {
        var (accessToken, accessExpiresAt) = await accessTokens.IssueAsync(user, sessionId, cancellationToken).ConfigureAwait(false);
        return new IssuedSession(accessToken, accessExpiresAt, refreshToken, new DateTimeOffset(refreshExpiresAt, TimeSpan.Zero));
    }

    private DateTime UtcNow() => time.GetUtcNow().UtcDateTime;
}
