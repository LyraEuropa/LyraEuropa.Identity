using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Internal;

/// <summary>Decides permissions from the authorization mode, roles, memberships and resource grants, always reading the database.</summary>
internal sealed class IdentityAuthorizationService(IdentityDb db, IOptions<LyraIdentityOptions> options, ILogger<IdentityAuthorizationService> logger)
    : IIdentityAuthorization
{
    public async Task<bool> HasPermissionAsync(
        Guid userId, string permission, Guid? organizationId = null, IdentityResource? resource = null, CancellationToken cancellationToken = default)
    {
        var user = await db.Users.AsNoTracking().Where(candidate => candidate.Id == userId)
            .Select(candidate => new { candidate.IsDisabled, candidate.IsAdministrator })
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (user is null || user.IsDisabled)
        {
            return false;
        }

        if (user.IsAdministrator)
        {
            return true;
        }

        if (!options.Value.Permissions.IsDeclared(permission))
        {
            logger.LogWarning("Permission {Permission} is checked but was never declared; it is refused.", permission);
            return false;
        }

        var scope = options.Value.Organizations.Enabled ? organizationId : null;
        if (scope is not null && !await IsMemberAsync(userId, scope.Value, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        // A resource of one organization is never reachable from another organization's scope, nor from no scope at all.
        if (resource?.OrganizationId is { } owner && owner != scope)
        {
            return false;
        }

        return await ModeGrantsAsync(userId, permission, scope, resource, cancellationToken).ConfigureAwait(false);
    }

    public Task<bool> IsAdministratorAsync(Guid userId, CancellationToken cancellationToken = default) =>
        db.Users.AsNoTracking().AnyAsync(user => user.Id == userId && user.IsAdministrator && !user.IsDisabled, cancellationToken);

    public Task<bool> IsMemberAsync(Guid userId, Guid organizationId, CancellationToken cancellationToken = default) =>
        db.Members.AsNoTracking().AnyAsync(member => member.UserId == userId && member.OrganizationId == organizationId, cancellationToken);

    private async Task<bool> ModeGrantsAsync(Guid userId, string permission, Guid? organizationId, IdentityResource? resource, CancellationToken cancellationToken)
    {
        var mode = options.Value.AuthorizationMode;
        if (mode == IdentityAuthorizationMode.None)
        {
            return true;
        }

        if (await RolesGrantAsync(userId, permission, organizationId, cancellationToken).ConfigureAwait(false))
        {
            return true;
        }

        // Grants made in the given organization, or application-wide grants when there is none, exactly like roles.
        return mode == IdentityAuthorizationMode.ResourcePermissions
            && resource is not null
            && await db.ResourceGrants.AsNoTracking().AnyAsync(
                grant => grant.UserId == userId && grant.OrganizationId == organizationId && grant.Permission == permission
                    && grant.ResourceType == resource.Type && grant.ResourceId == resource.Id,
                cancellationToken).ConfigureAwait(false);
    }

    // Roles held in the given organization, or application-wide roles when there is none.
    private Task<bool> RolesGrantAsync(Guid userId, string permission, Guid? organizationId, CancellationToken cancellationToken) =>
        db.UserRoles.AsNoTracking()
            .Where(assignment => assignment.UserId == userId && assignment.OrganizationId == organizationId)
            .Join(db.RolePermissions.AsNoTracking(), assignment => assignment.RoleId, grant => grant.RoleId, (_, grant) => grant.Permission)
            .AnyAsync(granted => granted == permission, cancellationToken);
}
