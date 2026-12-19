using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Who may view the application as whom, decided on the database at every start and again at every token renewal:
/// <list type="bullet">
/// <item>nobody views as themselves, as a disabled account, or as an administrator of the whole application;</item>
/// <item>an administrator of the whole application views as anyone else; when it names an organization, the target must belong to it;</item>
/// <item>an organization manager views as nobody unless the host turned <see cref="IdentityImpersonationOptions.AllowOrganizationManagers"/> on;
/// then it names an organization it manages and the target must belong to it. The target must hold no more than the
/// manager: every organization the target belongs to is one the manager manages and the target neither owns nor manages, and, in the modes
/// that read them, every permission the target holds through its roles (per organization and application-wide) and every resource grant of
/// the target is held by the manager too. Viewing as the target therefore never opens anything the manager could not reach itself.</item>
/// </list>
/// An organization manager is answered in an order that never tells it anything about an account outside the organization it names: an
/// organization it does not manage (or that does not exist) is one refusal whoever is named; inside an organization it manages, an unknown
/// id and an account that is not a member are one "no such member"; a member it may not view as (an administrator, a disabled account, a
/// member holding more than the manager) is one refusal, because the member listing the manager reads shows none of these facts. An
/// administrator, who can list every account anyway, gets the precise answers.
/// </summary>
internal sealed class ImpersonationPolicy(
    IdentityDb db, IIdentityAuthorization authorization, OrganizationRights rights, IOptions<LyraIdentityOptions> options)
{
    private static readonly IdentityError NoSuchMember = IdentityErrors.NotFound("No such member.");
    private static readonly IdentityError Self = IdentityErrors.Validation("You cannot view the application as yourself.");

    /// <summary>
    /// Decides a start or a renewal on the account with <paramref name="targetId"/>, read here: the answer is that account, or the refusal.
    /// </summary>
    public async Task<Outcome<LyraUser>> CheckAsync(Guid actorId, Guid targetId, Guid? organizationId, CancellationToken cancellationToken) =>
        await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false)
            ? await CheckForAdministratorAsync(actorId, targetId, organizationId, cancellationToken).ConfigureAwait(false)
            : await CheckForManagerAsync(actorId, targetId, organizationId, cancellationToken).ConfigureAwait(false);

    private async Task<Outcome<LyraUser>> CheckForAdministratorAsync(Guid actorId, Guid targetId, Guid? organizationId, CancellationToken cancellationToken)
    {
        var target = await db.Users.AsNoTracking().FirstOrDefaultAsync(user => user.Id == targetId, cancellationToken).ConfigureAwait(false);
        if (target is null)
        {
            return IdentityErrors.NotFound("No such user.");
        }

        if (Refusal(actorId, target) is { } refused)
        {
            return refused;
        }

        if (organizationId is not { } named)
        {
            return target;
        }

        if (!await db.Organizations.AnyAsync(organization => organization.Id == named, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such organization.");
        }

        return await authorization.IsMemberAsync(target.Id, named, cancellationToken).ConfigureAwait(false) ? target : NoSuchMember;
    }

    private async Task<Outcome<LyraUser>> CheckForManagerAsync(Guid actorId, Guid targetId, Guid? organizationId, CancellationToken cancellationToken)
    {
        // Organization managers view as someone only when the host allowed it; only an administrator works without an organization, and
        // only organizations give a manager any authority over others. Nothing about the target is read before the actor is known to
        // manage the organization it names.
        var value = options.Value;
        if (!value.Impersonation.AllowOrganizationManagers || organizationId is not { } scope || !value.Organizations.Enabled
            || !await rights.ManagesAsync(actorId, scope, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        // The target is read only as a member of that organization: an unknown id and an account outside it run the same query and get
        // the same answer.
        var target = await db.Users.AsNoTracking()
            .FirstOrDefaultAsync(user => user.Id == targetId && db.Members.Any(member => member.UserId == user.Id && member.OrganizationId == scope), cancellationToken)
            .ConfigureAwait(false);
        if (target is null)
        {
            return NoSuchMember;
        }

        if (target.Id == actorId)
        {
            return Self;
        }

        return target.IsDisabled || target.IsAdministrator || !await HoldsNoMoreThanAsync(actorId, target.Id, cancellationToken).ConfigureAwait(false)
            ? IdentityErrors.Forbidden
            : target;
    }

    private static IdentityError? Refusal(Guid actorId, LyraUser target) => target switch
    {
        _ when target.Id == actorId => Self,
        { IsDisabled: true } => IdentityErrors.Validation("The account is disabled."),
        { IsAdministrator: true } => IdentityErrors.Forbidden,
        _ => null,
    };

    private async Task<bool> HoldsNoMoreThanAsync(Guid actorId, Guid targetId, CancellationToken cancellationToken)
    {
        var organizations = await db.Members.AsNoTracking().Where(member => member.UserId == targetId).Select(member => member.OrganizationId)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var organizationId in organizations)
        {
            if (!await rights.ManagesAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false)
                || await rights.HoldsOwnerRoleAsync(targetId, organizationId, cancellationToken).ConfigureAwait(false)
                || await rights.ManagesAsync(targetId, organizationId, cancellationToken).ConfigureAwait(false))
            {
                return false;
            }
        }

        // Without authorization mode every member holds every permission: membership and ownership are all there is to compare.
        var mode = options.Value.AuthorizationMode;
        if (mode == IdentityAuthorizationMode.None)
        {
            return true;
        }

        var actorPermissions = new Dictionary<Guid, HashSet<string>>();
        foreach (var scope in organizations.Append(Guid.Empty))
        {
            var held = await PermissionsAsync(actorId, scope, actorPermissions, cancellationToken).ConfigureAwait(false);
            if (!(await RolePermissionsAsync(targetId, scope, cancellationToken).ConfigureAwait(false)).IsSubsetOf(held))
            {
                return false;
            }
        }

        return mode != IdentityAuthorizationMode.ResourcePermissions
            || await GrantsHeldAsync(actorId, targetId, actorPermissions, cancellationToken).ConfigureAwait(false);
    }

    // Every resource grant of the target is held by the actor, through a role permission in the same scope or the same grant.
    private async Task<bool> GrantsHeldAsync(Guid actorId, Guid targetId, Dictionary<Guid, HashSet<string>> actorPermissions, CancellationToken cancellationToken)
    {
        var grants = await db.ResourceGrants.AsNoTracking().Where(grant => grant.UserId == targetId).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var grant in grants)
        {
            var scope = grant.OrganizationId ?? Guid.Empty;
            var held = (await PermissionsAsync(actorId, scope, actorPermissions, cancellationToken).ConfigureAwait(false)).Contains(grant.Permission)
                || await db.ResourceGrants.AsNoTracking().AnyAsync(
                    candidate => candidate.UserId == actorId && candidate.OrganizationId == grant.OrganizationId && candidate.Permission == grant.Permission
                        && candidate.ResourceType == grant.ResourceType && candidate.ResourceId == grant.ResourceId,
                    cancellationToken).ConfigureAwait(false);
            if (!held)
            {
                return false;
            }
        }

        return true;
    }

    private async Task<HashSet<string>> PermissionsAsync(Guid userId, Guid scope, Dictionary<Guid, HashSet<string>> cache, CancellationToken cancellationToken)
    {
        if (!cache.TryGetValue(scope, out var permissions))
        {
            permissions = await RolePermissionsAsync(userId, scope, cancellationToken).ConfigureAwait(false);
            cache[scope] = permissions;
        }

        return permissions;
    }

    // Permissions of the roles held in one organization, or application-wide for Guid.Empty.
    private async Task<HashSet<string>> RolePermissionsAsync(Guid userId, Guid scope, CancellationToken cancellationToken)
    {
        Guid? organizationId = scope == Guid.Empty ? null : scope;
        var permissions = await db.UserRoles.AsNoTracking()
            .Where(assignment => assignment.UserId == userId && assignment.OrganizationId == organizationId)
            .Join(db.RolePermissions.AsNoTracking(), assignment => assignment.RoleId, grant => grant.RoleId, (_, grant) => grant.Permission)
            .Distinct().ToListAsync(cancellationToken).ConfigureAwait(false);
        return permissions.ToHashSet(StringComparer.Ordinal);
    }
}
