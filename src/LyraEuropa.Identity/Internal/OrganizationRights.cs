using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Who owns and who manages an organization, read from the database.</summary>
internal sealed class OrganizationRights(IdentityDb db, IIdentityAuthorization authorization, IOptions<LyraIdentityOptions> options)
{
    /// <summary>
    /// True when the user manages the members of the organization without being an administrator: an owner role in
    /// <see cref="IdentityAuthorizationMode.None"/> (where every member holds every permission), the
    /// <see cref="IdentityPermissions.ManageOrganization"/> permission through the roles held there in the other modes.
    /// </summary>
    public async Task<bool> ManagesAsync(Guid userId, Guid organizationId, bool isOwner, CancellationToken cancellationToken) =>
        options.Value.AuthorizationMode == IdentityAuthorizationMode.None
            ? isOwner && await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false)
            : await authorization.HasPermissionAsync(userId, IdentityPermissions.ManageOrganization, organizationId, null, cancellationToken).ConfigureAwait(false);

    /// <summary><see cref="ManagesAsync(Guid, Guid, bool, CancellationToken)"/>, reading the owner role first.</summary>
    public async Task<bool> ManagesAsync(Guid userId, Guid organizationId, CancellationToken cancellationToken) =>
        await ManagesAsync(userId, organizationId, await HoldsOwnerRoleAsync(userId, organizationId, cancellationToken).ConfigureAwait(false), cancellationToken)
            .ConfigureAwait(false);

    /// <summary>True when the user manages at least one of the organizations it belongs to. Organizations are on.</summary>
    public Task<bool> ManagesAnyAsync(Guid userId, CancellationToken cancellationToken) => Managed(userId).AnyAsync(cancellationToken);

    /// <summary>The organizations, among those the user belongs to, that it manages, read in one query. Organizations are on.</summary>
    public async Task<HashSet<Guid>> ManagedOrganizationsAsync(Guid userId, CancellationToken cancellationToken) =>
        [.. await Managed(userId).ToListAsync(cancellationToken).ConfigureAwait(false)];

    // The grouped form of ManagesAsync over every membership of the user, with organizations on: the owner role in mode None; otherwise
    // the manage permission through the roles held in that organization, or every organization for an administrator, and nothing for a
    // disabled account, as IIdentityAuthorization.HasPermissionAsync decides it.
    private IQueryable<Guid> Managed(Guid userId)
    {
        var memberships = db.Members.AsNoTracking().Where(member => member.UserId == userId).Select(member => member.OrganizationId);
        if (options.Value.AuthorizationMode == IdentityAuthorizationMode.None)
        {
            return memberships.Where(organizationId => db.UserRoles.Any(assignment => assignment.UserId == userId && assignment.OrganizationId == organizationId
                && db.Roles.Any(role => role.Id == assignment.RoleId && role.IsOwnerRole)));
        }

        var active = db.Users.AsNoTracking().Where(user => user.Id == userId && !user.IsDisabled);
        return memberships.Where(organizationId => active.Any(user => user.IsAdministrator)
            || (active.Any() && db.UserRoles.Any(assignment => assignment.UserId == userId && assignment.OrganizationId == organizationId
                && db.RolePermissions.Any(grant => grant.RoleId == assignment.RoleId && grant.Permission == IdentityPermissions.ManageOrganization))));
    }

    public Task<bool> HoldsOwnerRoleAsync(Guid userId, Guid organizationId, CancellationToken cancellationToken) =>
        OwnerAssignments(organizationId).AnyAsync(assignment => assignment.UserId == userId, cancellationToken);

    public IQueryable<LyraUserRole> OwnerAssignments(Guid organizationId) =>
        db.UserRoles.AsNoTracking().Where(assignment => assignment.OrganizationId == organizationId
            && db.Roles.Any(role => role.Id == assignment.RoleId && role.IsOwnerRole));
}
