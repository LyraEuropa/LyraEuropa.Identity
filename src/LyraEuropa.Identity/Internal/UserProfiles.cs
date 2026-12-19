using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Builds the contract views of users and memberships.</summary>
internal sealed class UserProfiles(IdentityDb db, IIdentityAuthorization authorization, OrganizationRights rights, IOptions<LyraIdentityOptions> options)
{
    public static DateTimeOffset Utc(DateTime value) => new(DateTime.SpecifyKind(value, DateTimeKind.Utc));

    public static UserSummary ToSummary(LyraUser user) => new(
        user.Id, user.Email, user.DisplayName, user.EmailConfirmed, user.IsDisabled, user.IsAdministrator, user.TwoFactorEnabled,
        Utc(user.CreatedAt), user.LastLoginAt is { } last ? Utc(last) : null);

    public async Task<UserProfile> ToProfileAsync(LyraUser user, CancellationToken cancellationToken)
    {
        var organizations = options.Value.Organizations.Enabled
            ? await MembershipsAsync(user.Id, cancellationToken).ConfigureAwait(false)
            : [];
        return new UserProfile(user.Id, user.Email, user.DisplayName, user.EmailConfirmed, user.TwoFactorEnabled, user.IsAdministrator, organizations);
    }

    public async Task<IReadOnlyList<OrganizationMembership>> MembershipsAsync(Guid userId, CancellationToken cancellationToken)
    {
        var organizations = await db.Members.AsNoTracking().Where(member => member.UserId == userId)
            .Join(db.Organizations.AsNoTracking(), member => member.OrganizationId, organization => organization.Id, (_, organization) => organization)
            .OrderBy(organization => organization.Name)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var roles = await RoleNamesAsync(db.UserRoles.Where(role => role.UserId == userId && role.OrganizationId != null), cancellationToken).ConfigureAwait(false);
        var administrator = await authorization.IsAdministratorAsync(userId, cancellationToken).ConfigureAwait(false);
        var managed = await rights.ManagedOrganizationsAsync(userId, cancellationToken).ConfigureAwait(false);
        return [.. organizations.Select(organization => new OrganizationMembership(organization.Id, organization.Name, organization.Slug, NamesIn(roles, organization.Id, userId))
        {
            Manages = administrator || managed.Contains(organization.Id),
        })];
    }

    public async Task<IReadOnlyList<OrganizationMemberSummary>> MembersAsync(Guid organizationId, CancellationToken cancellationToken)
    {
        var users = await db.Members.AsNoTracking().Where(member => member.OrganizationId == organizationId)
            .Join(db.Users.AsNoTracking(), member => member.UserId, user => user.Id, (_, user) => user)
            .OrderBy(user => user.Email)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var roles = await RoleNamesAsync(db.UserRoles.Where(role => role.OrganizationId == organizationId), cancellationToken).ConfigureAwait(false);
        return [.. users.Select(user => new OrganizationMemberSummary(user.Id, user.Email, user.DisplayName, NamesIn(roles, organizationId, user.Id)))];
    }

    private async Task<List<HeldRole>> RoleNamesAsync(IQueryable<LyraUserRole> assignments, CancellationToken cancellationToken) =>
        await assignments.AsNoTracking()
            .Join(db.Roles.AsNoTracking(), assignment => assignment.RoleId, role => role.Id, (assignment, role) => new HeldRole(assignment.UserId, assignment.OrganizationId, role.Name))
            .ToListAsync(cancellationToken).ConfigureAwait(false);

    private static string[] NamesIn(List<HeldRole> roles, Guid organizationId, Guid userId) =>
        [.. roles.Where(role => role.OrganizationId == organizationId && role.UserId == userId).Select(role => role.Name).Order(StringComparer.Ordinal)];
}
