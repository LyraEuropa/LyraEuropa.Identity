using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Starts, stops and lists impersonations. The actor and its session come from the validated access token, never from the request; the
/// target is resolved on the server and <see cref="ImpersonationPolicy"/> decides every start. The impersonation is bound to the actor's
/// session: it ends when that session ends, when its duration runs out, or when the actor stops it.
/// </summary>
internal sealed class ImpersonationService(
    IdentityDb db,
    ImpersonationPolicy policy,
    ImpersonationLog log,
    AccessTokenIssuer issuer,
    IIdentityAuthorization authorization,
    OrganizationRights rights,
    IOptions<LyraIdentityOptions> options,
    TimeProvider time)
{
    public const int MaximumIpAddressLength = 64;

    public async Task<Outcome<ImpersonationResponse>> StartAsync(
        Guid actorId, Guid sessionId, StartImpersonationRequest? request, string? ipAddress, CancellationToken cancellationToken)
    {
        if (!options.Value.Impersonation.Enabled)
        {
            return IdentityErrors.FeatureDisabled;
        }

        // An actor who may view as nobody (neither an administrator nor, when the host allows organization managers, a manager of an
        // organization) gets the same refusal whatever it sends, before any user or organization is looked up, so the answers never tell
        // which accounts or organizations exist.
        var administrator = await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false);
        if (!administrator && !await MayManageAnyAsync(actorId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        var reason = request?.Reason?.Trim();
        if (request is null || request.UserId == Guid.Empty || string.IsNullOrEmpty(reason) || reason.Length > StartImpersonationRequest.MaximumReasonLength)
        {
            return IdentityErrors.Validation($"Name the user and give a reason of at most {StartImpersonationRequest.MaximumReasonLength} characters.");
        }

        // The policy reads the target and answers an unknown id too, so that an organization manager cannot tell it from an account
        // outside its organization.
        var target = await policy.CheckAsync(actorId, request.UserId, request.OrganizationId, cancellationToken).ConfigureAwait(false);
        if (target.Error is not null)
        {
            return target.Error;
        }

        var start = new Start(actorId, sessionId, target.Value!, request.OrganizationId, reason, Truncate(ipAddress), administrator);
        return await db.SerializedForSessionAsync(sessionId, token => OpenAsync(start, token), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Ends the impersonation of the access token and answers the actor's own access token for the same session.</summary>
    public async Task<Outcome<AccessTokenResponse>> StopAsync(Guid impersonationId, Guid actorId, Guid sessionId, CancellationToken cancellationToken)
    {
        await log.EndAsync(impersonationId, ImpersonationEndReasons.Stopped, cancellationToken).ConfigureAwait(false);
        var actor = await db.Users.AsNoTracking().FirstOrDefaultAsync(user => user.Id == actorId && !user.IsDisabled, cancellationToken).ConfigureAwait(false);
        if (actor is null)
        {
            return IdentityErrors.SessionExpired;
        }

        var (token, expiresAt) = issuer.Issue(actor, sessionId);
        return new AccessTokenResponse(token, expiresAt);
    }

    /// <summary>
    /// The audit trail, newest first: every record for an administrator, the records of one organization it manages for an organization
    /// manager when the host allows organization managers to view as their members, nothing otherwise. A record whose duration ran out without another end reads as expired at its expiry. An organization manager does not see the
    /// remote address of a record an administrator started: that address is the administrator's personal data, of no use to the manager;
    /// the reason stays, because it is the justification owed to the organization whose member was viewed.
    /// </summary>
    public async Task<Outcome<PagedResult<ImpersonationRecord>>> ListAsync(
        Guid actorId, Guid? organizationId, int? skip, int? take, CancellationToken cancellationToken)
    {
        // Without the opt-in, an organization manager reads no record, with the very refusal of a plain user.
        var administrator = await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false);
        if (!administrator && (!options.Value.Impersonation.AllowOrganizationManagers || organizationId is not { } scope
            || !await rights.ManagesAsync(actorId, scope, cancellationToken).ConfigureAwait(false)))
        {
            return IdentityErrors.Forbidden;
        }

        var query = db.Impersonations.AsNoTracking();
        if (organizationId is not null)
        {
            query = query.Where(impersonation => impersonation.OrganizationId == organizationId);
        }

        var total = await query.CountAsync(cancellationToken).ConfigureAwait(false);
        var page = await query.OrderByDescending(impersonation => impersonation.StartedAt).ThenBy(impersonation => impersonation.Id)
            .Skip(Math.Max(0, skip ?? 0))
            .Take(Math.Clamp(take ?? AdminUserService.DefaultPageSize, 1, AdminUserService.MaximumPageSize))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var now = time.GetUtcNow().UtcDateTime;
        return new PagedResult<ImpersonationRecord>([.. page.Select(impersonation => ToRecord(impersonation, now, administrator))], total);
    }

    // Runs under the session lock: a start that ran at the same moment from the same session is ended here, so one runs at a time.
    private async Task<Outcome<ImpersonationResponse>> OpenAsync(Start start, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var session = await db.Sessions.AsNoTracking()
            .Where(candidate => candidate.Id == start.SessionId && candidate.UserId == start.ActorId && candidate.RevokedAt == null && candidate.AbsoluteExpiresAt > now)
            .Join(db.Users.AsNoTracking(), candidate => candidate.UserId, user => user.Id, (candidate, user) => new { candidate.AbsoluteExpiresAt, Actor = user })
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            // The session ended between the token check and this start.
            return IdentityErrors.SessionExpired;
        }

        await log.EndForSessionAsync(start.SessionId, ImpersonationEndReasons.Replaced, cancellationToken).ConfigureAwait(false);
        var duration = now + options.Value.Impersonation.Duration;
        var impersonation = new LyraImpersonation
        {
            Id = Guid.NewGuid(),
            SessionId = start.SessionId,
            ActorUserId = start.ActorId,
            ActorEmail = session.Actor.Email,
            TargetUserId = start.Target.Id,
            TargetEmail = start.Target.Email,
            OrganizationId = start.OrganizationId,
            Reason = start.Reason,
            IpAddress = start.IpAddress,
            StartedByAdministrator = start.ByAdministrator,
            StartedAt = now,
            ExpiresAt = duration < session.AbsoluteExpiresAt ? duration : session.AbsoluteExpiresAt,
        };
        db.Impersonations.Add(impersonation);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        var (token, expiresAt) = issuer.Issue(start.Target, start.SessionId, new ImpersonationGrant(impersonation.Id, session.Actor));
        return new ImpersonationResponse(impersonation.Id, token, expiresAt, UserProfiles.Utc(impersonation.ExpiresAt));
    }

    private static ImpersonationRecord ToRecord(LyraImpersonation impersonation, DateTime now, bool readByAdministrator)
    {
        var expired = impersonation.EndedAt is null && impersonation.ExpiresAt <= now;
        var endedAt = expired ? impersonation.ExpiresAt : impersonation.EndedAt;
        return new ImpersonationRecord(
            impersonation.Id,
            impersonation.ActorUserId,
            impersonation.ActorEmail,
            impersonation.TargetUserId,
            impersonation.TargetEmail,
            impersonation.OrganizationId,
            impersonation.Reason,
            readByAdministrator || !impersonation.StartedByAdministrator ? impersonation.IpAddress : null,
            UserProfiles.Utc(impersonation.StartedAt),
            UserProfiles.Utc(impersonation.ExpiresAt),
            endedAt is { } ended ? UserProfiles.Utc(ended) : null,
            expired ? ImpersonationEndReasons.Expired : impersonation.EndReason);
    }

    // An organization manager may view as someone only when the host allowed organization managers to.
    private async Task<bool> MayManageAnyAsync(Guid actorId, CancellationToken cancellationToken) =>
        options.Value.Impersonation.AllowOrganizationManagers && options.Value.Organizations.Enabled
            && await rights.ManagesAnyAsync(actorId, cancellationToken).ConfigureAwait(false);

    private static string? Truncate(string? ipAddress) =>
        ipAddress is { Length: > MaximumIpAddressLength } ? ipAddress[..MaximumIpAddressLength] : ipAddress;

    private sealed record Start(Guid ActorId, Guid SessionId, LyraUser Target, Guid? OrganizationId, string Reason, string? IpAddress, bool ByAdministrator);
}
