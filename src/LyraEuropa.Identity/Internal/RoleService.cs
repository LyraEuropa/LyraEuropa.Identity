using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Roles and role assignments. A role only carries declared permission keys.</summary>
internal sealed class RoleService(IdentityDb db, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    private const int MaximumRoleNameLength = 100;

    public async Task<List<RoleSummary>> ListAsync(CancellationToken cancellationToken)
    {
        var roles = await db.Roles.AsNoTracking().OrderBy(role => role.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        var permissions = await db.RolePermissions.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        return [.. roles.Select(role => ToSummary(role, permissions.Where(grant => grant.RoleId == role.Id).Select(grant => grant.Permission)))];
    }

    public async Task<Outcome<RoleSummary>> CreateAsync(SaveRoleRequest? request, CancellationToken cancellationToken)
    {
        var invalid = await ValidateAsync(request, null, cancellationToken).ConfigureAwait(false);
        if (invalid is not null)
        {
            return invalid;
        }

        var role = new LyraRole { Id = Guid.NewGuid(), Name = request!.Name.Trim(), CreatedAt = time.GetUtcNow().UtcDateTime };
        db.Roles.Add(role);
        var permissions = SetPermissions(role.Id, request.Permissions);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return ToSummary(role, permissions);
    }

    public async Task<Outcome<RoleSummary>> UpdateAsync(Guid roleId, SaveRoleRequest? request, CancellationToken cancellationToken)
    {
        var role = await db.Roles.FirstOrDefaultAsync(candidate => candidate.Id == roleId, cancellationToken).ConfigureAwait(false);
        if (role is null)
        {
            return RoleNotFound;
        }

        var invalid = await ValidateAsync(request, roleId, cancellationToken).ConfigureAwait(false);
        if (invalid is not null)
        {
            return invalid;
        }

        role.Name = request!.Name.Trim();
        await db.RolePermissions.Where(grant => grant.RoleId == roleId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        var permissions = SetPermissions(roleId, request.Permissions);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return ToSummary(role, permissions);
    }

    public async Task<IdentityError?> DeleteAsync(Guid roleId, CancellationToken cancellationToken)
    {
        var role = await db.Roles.FirstOrDefaultAsync(candidate => candidate.Id == roleId, cancellationToken).ConfigureAwait(false);
        if (role is null)
        {
            return RoleNotFound;
        }

        if (role.IsOwnerRole)
        {
            return IdentityErrors.Validation("The organization owner role cannot be deleted.");
        }

        db.Roles.Remove(role);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    public async Task<IdentityError?> AssignAsync(AssignRoleRequest? request, CancellationToken cancellationToken)
    {
        var invalid = await ValidateAssignmentAsync(request, cancellationToken).ConfigureAwait(false);
        if (invalid is not null)
        {
            return invalid;
        }

        if (!await AssignmentQuery(request!).AnyAsync(cancellationToken).ConfigureAwait(false))
        {
            db.UserRoles.Add(new LyraUserRole { Id = Guid.NewGuid(), UserId = request!.UserId, RoleId = request.RoleId, OrganizationId = request.OrganizationId });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    public async Task<IdentityError?> UnassignAsync(AssignRoleRequest? request, CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return IdentityErrors.Validation("The assignment is required.");
        }

        // An assignment in an organization may be its last owner: the check and the removal run under the organization lock, so two
        // removals of the two owners at the same moment cannot both pass.
        return request.OrganizationId is { } organizationId
            ? await db.SerializedForOrganizationAsync(organizationId, token => UnassignCheckedAsync(request, token), cancellationToken).ConfigureAwait(false)
            : await UnassignCheckedAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<IdentityError?> UnassignCheckedAsync(AssignRoleRequest request, CancellationToken cancellationToken)
    {
        if (await RemovesLastOwnerAsync(request, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.LastOwner;
        }

        await AssignmentQuery(request).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    // An organization keeps at least one owner, whoever removes the role (administrators included).
    private async Task<bool> RemovesLastOwnerAsync(AssignRoleRequest request, CancellationToken cancellationToken)
    {
        if (request.OrganizationId is not { } organizationId
            || !await db.Roles.AnyAsync(role => role.Id == request.RoleId && role.IsOwnerRole, cancellationToken).ConfigureAwait(false)
            || !await AssignmentQuery(request).AnyAsync(cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        var otherOwner = await db.UserRoles.AsNoTracking()
            .Where(assignment => assignment.OrganizationId == organizationId
                && !(assignment.UserId == request.UserId && assignment.RoleId == request.RoleId)
                && db.Roles.Any(role => role.Id == assignment.RoleId && role.IsOwnerRole))
            .AnyAsync(cancellationToken).ConfigureAwait(false);
        return !otherOwner;
    }

    private IQueryable<LyraUserRole> AssignmentQuery(AssignRoleRequest request) =>
        db.UserRoles.Where(assignment => assignment.UserId == request.UserId && assignment.RoleId == request.RoleId && assignment.OrganizationId == request.OrganizationId);

    private async Task<IdentityError?> ValidateAsync(SaveRoleRequest? request, Guid? roleId, CancellationToken cancellationToken)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > MaximumRoleNameLength)
        {
            return IdentityErrors.Validation($"The role name is required and has at most {MaximumRoleNameLength} characters.");
        }

        var undeclared = (request.Permissions ?? []).Where(permission => !options.Value.Permissions.IsDeclared(permission)).ToList();
        if (undeclared.Count > 0)
        {
            return IdentityErrors.Validation($"The permission '{undeclared[0]}' is not declared by the application.");
        }

        var name = request.Name.Trim();
        var taken = await db.Roles.AnyAsync(role => role.Name == name && role.Id != roleId, cancellationToken).ConfigureAwait(false);
        return taken ? IdentityErrors.Validation("A role already uses this name.") : null;
    }

    private async Task<IdentityError?> ValidateAssignmentAsync(AssignRoleRequest? request, CancellationToken cancellationToken)
    {
        if (request is null)
        {
            return IdentityErrors.Validation("The assignment is required.");
        }

        if (!await db.Users.AnyAsync(user => user.Id == request.UserId, cancellationToken).ConfigureAwait(false)
            || !await db.Roles.AnyAsync(role => role.Id == request.RoleId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such user or role.");
        }

        if (request.OrganizationId is not { } organizationId)
        {
            return null;
        }

        if (!options.Value.Organizations.Enabled)
        {
            return IdentityErrors.FeatureDisabled;
        }

        var member = await db.Members.AnyAsync(candidate => candidate.OrganizationId == organizationId && candidate.UserId == request.UserId, cancellationToken)
            .ConfigureAwait(false);
        return member ? null : IdentityErrors.Validation("The user is not a member of the organization.");
    }

    private List<string> SetPermissions(Guid roleId, IReadOnlyList<string>? permissions)
    {
        var distinct = (permissions ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        db.RolePermissions.AddRange(distinct.Select(permission => new LyraRolePermission { RoleId = roleId, Permission = permission }));
        return distinct;
    }

    private static RoleSummary ToSummary(LyraRole role, IEnumerable<string> permissions) =>
        new(role.Id, role.Name, [.. permissions.Order(StringComparer.Ordinal)]);

    private static IdentityError RoleNotFound => IdentityErrors.NotFound("No such role.");
}
