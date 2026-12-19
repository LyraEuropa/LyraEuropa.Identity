using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Bearer events: a valid signature is not enough, the session must still be open and the user enabled, so logout, revocation and
/// disabling take effect at once. A session that runs an impersonation accepts only the tokens of that impersonation, and an impersonation
/// token only while the impersonation runs, so a stopped, expired or replaced impersonation and a token of the actor issued before the start
/// are refused at once. With impersonation turned off by the host, every impersonation token is refused (kill switch); with organization
/// managers no longer allowed, every token of an impersonation an organization manager started is refused. The next renewal ends the
/// impersonation and answers the actor's own token. Refusals answer problem details.
/// </summary>
internal static class SessionTokenEvents
{
    public static async Task OnTokenValidatedAsync(TokenValidatedContext context)
    {
        var principal = context.Principal;
        var userId = principal?.GetIdentityUserId();
        var sessionId = principal?.GetIdentitySessionId();
        if (userId is null || sessionId is null)
        {
            context.Fail("The access token carries no user or session.");
            return;
        }

        // Both identifiers were read from it: the principal is there.
        var signedIn = principal!;
        var services = context.HttpContext.RequestServices;
        var db = services.GetRequiredService<IdentityDb>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow().UtcDateTime;
        var impersonation = services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.Impersonation;
        var active = signedIn.IsIdentityImpersonation()
            ? impersonation.Enabled
                && await IsRunningImpersonationAsync(
                    db, signedIn, userId.Value, sessionId.Value, impersonation.AllowOrganizationManagers, now, context.HttpContext.RequestAborted).ConfigureAwait(false)
            : await db.Sessions.AsNoTracking()
                .Where(session => session.Id == sessionId && session.UserId == userId && session.RevokedAt == null && session.AbsoluteExpiresAt > now)
                .Join(db.Users.AsNoTracking(), session => session.UserId, user => user.Id, (_, user) => user)
                .AnyAsync(
                    user => !user.IsDisabled && !db.Impersonations.Any(
                        impersonation => impersonation.SessionId == sessionId && impersonation.EndedAt == null && impersonation.ExpiresAt > now),
                    context.HttpContext.RequestAborted).ConfigureAwait(false);
        if (!active)
        {
            context.Fail("The session is closed, the account is disabled, impersonation is off or no longer allowed to its actor, or the impersonation is not the one the session runs.");
        }
    }

    // The impersonation of the token runs on the session of the token, the actor of the token owns that session, both accounts are enabled,
    // and an administrator started it unless organization managers are allowed.
    private static async Task<bool> IsRunningImpersonationAsync(
        IdentityDb db, ClaimsPrincipal principal, Guid targetId, Guid sessionId, bool managersAllowed, DateTime now, CancellationToken cancellationToken)
    {
        var impersonationId = principal.GetIdentityImpersonationId();
        var actorId = principal.GetIdentityActorId();
        if (impersonationId is null || actorId is null)
        {
            return false;
        }

        return await db.Impersonations.AsNoTracking()
            .Where(impersonation => impersonation.Id == impersonationId && impersonation.SessionId == sessionId && impersonation.ActorUserId == actorId
                && impersonation.TargetUserId == targetId && impersonation.EndedAt == null && impersonation.ExpiresAt > now
                && (managersAllowed || impersonation.StartedByAdministrator))
            .Join(db.Sessions.AsNoTracking(), impersonation => impersonation.SessionId, session => session.Id, (_, session) => session)
            .AnyAsync(
                session => session.UserId == actorId && session.RevokedAt == null && session.AbsoluteExpiresAt > now
                    && db.Users.Any(user => user.Id == actorId && !user.IsDisabled)
                    && db.Users.Any(user => user.Id == targetId && !user.IsDisabled),
                cancellationToken).ConfigureAwait(false);
    }

    public static async Task OnChallengeAsync(JwtBearerChallengeContext context)
    {
        if (context.Response.HasStarted)
        {
            return;
        }

        context.HandleResponse();
        context.Response.Headers.WWWAuthenticate = "Bearer";
        await ProblemResults.WriteAsync(context.HttpContext, IdentityErrors.SessionExpired).ConfigureAwait(false);
    }

    public static Task OnForbiddenAsync(ForbiddenContext context) =>
        context.Response.HasStarted ? Task.CompletedTask : ProblemResults.WriteAsync(context.HttpContext, IdentityErrors.Forbidden);
}
