using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// The access token a session gets at each renewal: its user's own, or, while an impersonation started from this session runs and the
/// rules still allow it, the target's with the actor claim. An impersonation the rules no longer allow ends here, at the latest one access
/// token lifetime after the change; one an organization manager started ends here once organization managers are no longer allowed,
/// whatever the actor became since. With impersonation turned off by the host, a running impersonation ends at its next renewal
/// (<see cref="ImpersonationEndReasons.Disabled"/>).
/// </summary>
internal sealed class SessionAccessTokens(
    AccessTokenIssuer issuer, ImpersonationPolicy policy, ImpersonationLog log, IOptions<LyraIdentityOptions> options)
{
    public async Task<(string Token, DateTimeOffset ExpiresAt)> IssueAsync(LyraUser sessionUser, Guid sessionId, CancellationToken cancellationToken)
    {
        var running = await log.Running(sessionId).AsNoTracking().Where(impersonation => impersonation.ActorUserId == sessionUser.Id)
            .OrderByDescending(impersonation => impersonation.StartedAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (running is null)
        {
            return issuer.Issue(sessionUser, sessionId);
        }

        if (!options.Value.Impersonation.Enabled)
        {
            await log.EndAsync(running.Id, ImpersonationEndReasons.Disabled, cancellationToken).ConfigureAwait(false);
            return issuer.Issue(sessionUser, sessionId);
        }

        // An impersonation a manager started stays a manager's, as its audit row says, even when the actor became an administrator since:
        // without the opt-in, the token validation refuses its tokens, so the renewal ends it instead of issuing one.
        var allowedForItsStarter = running.StartedByAdministrator || options.Value.Impersonation.AllowOrganizationManagers;
        if (allowedForItsStarter
            && (await policy.CheckAsync(sessionUser.Id, running.TargetUserId, running.OrganizationId, cancellationToken).ConfigureAwait(false)).Value is { } target)
        {
            return issuer.Issue(target, sessionId, new ImpersonationGrant(running.Id, sessionUser));
        }

        await log.EndAsync(running.Id, ImpersonationEndReasons.NoLongerAllowed, cancellationToken).ConfigureAwait(false);
        return issuer.Issue(sessionUser, sessionId);
    }
}
