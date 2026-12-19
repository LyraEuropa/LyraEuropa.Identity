using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Organizations and their members. Members are listed to members and administrators. Managing members (adding one, replacing
/// its roles, removing one) needs an administrator, or a caller who, in that organization:
/// <list type="bullet">
/// <item>holds an owner role in <see cref="IdentityAuthorizationMode.None"/> (where every member holds every permission, so the
/// management permission alone would let any member manage), or holds the <see cref="IdentityPermissions.ManageOrganization"/>
/// permission through the roles held in that organization in the other modes;</item>
/// <item>assigns only roles whose permissions are all among the permissions of the roles the caller holds in that organization
/// (an owner holds exactly the permissions of the owner role, nothing more), and assigns an owner role only when holding one;</item>
/// <item>removes or changes the roles of an owner only when holding an owner role.</item>
/// </list>
/// No change may leave the organization without an owner, administrators included: the changes of the members of one organization run
/// one after the other (see <see cref="IdentityDb.SerializedForOrganizationAsync"/>), so two owners removing or demoting each other at
/// the same moment cannot both succeed.
/// </summary>
internal sealed class OrganizationService(
    IdentityDb db,
    IIdentityAuthorization authorization,
    OrganizationRights rights,
    UserProfiles profiles,
    IdentityFeatureState features,
    IOptions<LyraIdentityOptions> options,
    TimeProvider time)
{
    private const int MaximumRolesPerMember = 50;
    private const int MaximumSlugAttempts = 3;

    public async Task<Outcome<OrganizationSummary>> CreateAsync(Guid userId, CreateOrganizationRequest? request, CancellationToken cancellationToken)
    {
        if (!options.Value.Organizations.AnyUserCanCreate && !await authorization.IsAdministratorAsync(userId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Forbidden;
        }

        if (!InputRules.IsValidName(request?.Name))
        {
            return IdentityErrors.Validation($"The organization name is required and has at most {InputRules.MaximumNameLength} characters.");
        }

        var now = time.GetUtcNow().UtcDateTime;
        var name = request!.Name.Trim();
        var ownerRoles = await db.Roles.Where(role => role.IsOwnerRole).Select(role => role.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        for (var attempt = 1; ; attempt++)
        {
            var organization = new LyraOrganization { Id = Guid.NewGuid(), Name = name, Slug = await UniqueSlugAsync(name, cancellationToken).ConfigureAwait(false), CreatedAt = now };
            var member = new LyraOrganizationMember { OrganizationId = organization.Id, UserId = userId, JoinedAt = now };
            var assignments = ownerRoles.Select(roleId => new LyraUserRole { Id = Guid.NewGuid(), UserId = userId, RoleId = roleId, OrganizationId = organization.Id }).ToList();
            db.Organizations.Add(organization);
            db.Members.Add(member);
            db.UserRoles.AddRange(assignments);
            try
            {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                return new OrganizationSummary(organization.Id, organization.Name, organization.Slug, UserProfiles.Utc(now));
            }
            catch (DbUpdateException)
            {
                // Another creation of the same name can save the chosen slug between the read and this save; the unique index refuses
                // this one, which then takes the next free slug. Any other refusal is not a taken slug and surfaces as it is.
                db.Detach(organization);
                db.Detach(member);
                assignments.ForEach(db.Detach);
                if (!await db.Organizations.AnyAsync(row => row.Slug == organization.Slug, cancellationToken).ConfigureAwait(false))
                {
                    throw;
                }

                if (attempt == MaximumSlugAttempts)
                {
                    return IdentityErrors.SlugContention;
                }
            }
        }
    }

    public async Task<Outcome<IReadOnlyList<OrganizationMemberSummary>>> ListMembersAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var missing = await OrganizationMissingAsync(organizationId, cancellationToken).ConfigureAwait(false);
        if (missing is not null)
        {
            return missing;
        }

        var allowed = await authorization.IsMemberAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false)
            || await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false);
        return allowed
            ? new Outcome<IReadOnlyList<OrganizationMemberSummary>>(await profiles.MembersAsync(organizationId, cancellationToken).ConfigureAwait(false), null)
            : IdentityErrors.Forbidden;
    }

    /// <summary>
    /// Adds the account that uses an address, or replaces the roles of a member. The answer is the same whether or not an account uses
    /// the address: every refusal that does not depend on the account (the caller's rights, the address format, the roles) comes before
    /// the account is looked up, and an address no account uses (or, when addresses must be confirmed, whose account has not confirmed
    /// it) changes nothing and answers as a success. Only a member's own facts (an owner's roles, the last owner) refuse afterwards, and
    /// the member listing shows them already.
    /// </summary>
    public Task<IdentityError?> AddMemberAsync(Guid actorId, Guid organizationId, AddOrganizationMemberRequest? request, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => SetMemberRolesAsync(actorId, organizationId, request, token), cancellationToken);

    /// <summary>Removes the member, its roles and its resource grants in that organization.</summary>
    public Task<IdentityError?> RemoveMemberAsync(Guid actorId, Guid organizationId, Guid userId, CancellationToken cancellationToken) =>
        db.SerializedForOrganizationAsync(organizationId, token => RemoveMemberSerializedAsync(actorId, organizationId, userId, token), cancellationToken);

    // Runs under the organization lock: the rights of the caller and the owners left are read after any concurrent change committed.
    private async Task<IdentityError?> SetMemberRolesAsync(Guid actorId, Guid organizationId, AddOrganizationMemberRequest? request, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        var roleIds = (request?.RoleIds ?? []).Distinct().ToList();
        if (roleIds.Count > MaximumRolesPerMember)
        {
            return IdentityErrors.Validation($"A member holds at most {MaximumRolesPerMember} roles.");
        }

        if (!InputRules.IsValidEmail(request?.Email))
        {
            return IdentityErrors.Validation("Give the e-mail address of the account to add.");
        }

        var roles = await db.Roles.AsNoTracking().Where(role => roleIds.Contains(role.Id)).Select(role => role.IsOwnerRole)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        if (roles.Count != roleIds.Count)
        {
            return IdentityErrors.NotFound("No such role.");
        }

        var keepsOwner = roles.Contains(true);
        var refused = await CheckAssignableAsync(manager.Value!, actorId, organizationId, roleIds, keepsOwner, cancellationToken).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        // From here on the account decides: an address no account may join with changes nothing and answers as the success below.
        var user = await FindUserAsync(request!.Email, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return null;
        }

        refused = await CheckOwnerChangeAsync(manager.Value!, organizationId, user.Id, keepsOwner, cancellationToken).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        await EnsureMemberAsync(organizationId, user.Id, cancellationToken).ConfigureAwait(false);
        await db.UserRoles.Where(role => role.UserId == user.Id && role.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        db.UserRoles.AddRange(roleIds.Select(roleId => new LyraUserRole { Id = Guid.NewGuid(), UserId = user.Id, RoleId = roleId, OrganizationId = organizationId }));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    // Runs under the organization lock, like SetMemberRolesAsync.
    private async Task<IdentityError?> RemoveMemberSerializedAsync(Guid actorId, Guid organizationId, Guid userId, CancellationToken cancellationToken)
    {
        var manager = await CheckManagerAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        if (manager.Error is not null)
        {
            return manager.Error;
        }

        var refused = await CheckOwnerChangeAsync(manager.Value!, organizationId, userId, keepsOwner: false, cancellationToken).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        await db.UserRoles.Where(role => role.UserId == userId && role.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        await db.ResourceGrants.Where(grant => grant.UserId == userId && grant.OrganizationId == organizationId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        var removed = await db.Members.Where(member => member.UserId == userId && member.OrganizationId == organizationId)
            .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return removed == 0 ? IdentityErrors.NotFound("No such member.") : null;
    }

    private async Task<Outcome<Manager>> CheckManagerAsync(Guid actorId, Guid organizationId, CancellationToken cancellationToken)
    {
        var missing = await OrganizationMissingAsync(organizationId, cancellationToken).ConfigureAwait(false);
        if (missing is not null)
        {
            return missing;
        }

        if (await authorization.IsAdministratorAsync(actorId, cancellationToken).ConfigureAwait(false))
        {
            return new Manager(IsAdministrator: true, IsOwner: false);
        }

        var isOwner = await rights.HoldsOwnerRoleAsync(actorId, organizationId, cancellationToken).ConfigureAwait(false);
        var allowed = await rights.ManagesAsync(actorId, organizationId, isOwner, cancellationToken).ConfigureAwait(false);
        return allowed ? new Manager(IsAdministrator: false, isOwner) : IdentityErrors.Forbidden;
    }

    // A non-administrator never hands out more than it holds in this organization, and never makes an owner without being one.
    private async Task<IdentityError?> CheckAssignableAsync(
        Manager manager, Guid actorId, Guid organizationId, List<Guid> roleIds, bool assignsOwner, CancellationToken cancellationToken)
    {
        if (manager.IsAdministrator)
        {
            return null;
        }

        if (assignsOwner && !manager.IsOwner)
        {
            return IdentityErrors.Forbidden;
        }

        var held = await db.UserRoles.AsNoTracking()
            .Where(assignment => assignment.UserId == actorId && assignment.OrganizationId == organizationId)
            .Join(db.RolePermissions.AsNoTracking(), assignment => assignment.RoleId, grant => grant.RoleId, (_, grant) => grant.Permission)
            .Distinct().ToListAsync(cancellationToken).ConfigureAwait(false);
        var exceeds = await db.RolePermissions.AsNoTracking()
            .AnyAsync(grant => roleIds.Contains(grant.RoleId) && !held.Contains(grant.Permission), cancellationToken).ConfigureAwait(false);
        return exceeds ? IdentityErrors.Forbidden : null;
    }

    // Only an owner or an administrator touches an owner, and the organization always keeps at least one owner.
    private async Task<IdentityError?> CheckOwnerChangeAsync(Manager manager, Guid organizationId, Guid userId, bool keepsOwner, CancellationToken cancellationToken)
    {
        if (!await rights.HoldsOwnerRoleAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        if (!manager.IsAdministrator && !manager.IsOwner)
        {
            return IdentityErrors.Forbidden;
        }

        if (keepsOwner)
        {
            return null;
        }

        var otherOwner = await rights.OwnerAssignments(organizationId).AnyAsync(assignment => assignment.UserId != userId, cancellationToken).ConfigureAwait(false);
        return otherOwner ? null : IdentityErrors.LastOwner;
    }

    private async Task<IdentityError?> OrganizationMissingAsync(Guid organizationId, CancellationToken cancellationToken) =>
        await db.Organizations.AnyAsync(organization => organization.Id == organizationId, cancellationToken).ConfigureAwait(false)
            ? null
            : IdentityErrors.NotFound("No such organization.");

    private async Task EnsureMemberAsync(Guid organizationId, Guid userId, CancellationToken cancellationToken)
    {
        if (!await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false))
        {
            db.Members.Add(new LyraOrganizationMember { OrganizationId = organizationId, UserId = userId, JoinedAt = time.GetUtcNow().UtcDateTime });
        }
    }

    private async Task<LyraUser?> FindUserAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = InputRules.NormalizeEmail(email);
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
        return user is { EmailConfirmed: false } && features.EmailConfirmationRequired ? null : user;
    }

    // The slug of the name, or the first free "-2", "-3"... after it, read in one statement whatever the number of organizations sharing
    // that slug. A slug has at most 100 characters and the stored slug 120, so a suffix always fits.
    private async Task<string> UniqueSlugAsync(string name, CancellationToken cancellationToken)
    {
        var baseSlug = Slugs.From(name);
        var prefix = baseSlug + "-";
        var taken = (await db.Organizations.AsNoTracking()
            .Where(organization => organization.Slug == baseSlug || organization.Slug.StartsWith(prefix))
            .Select(organization => organization.Slug)
            .ToListAsync(cancellationToken).ConfigureAwait(false)).ToHashSet(StringComparer.Ordinal);
        var slug = baseSlug;
        for (var suffix = 2; taken.Contains(slug); suffix++)
        {
            slug = $"{baseSlug}-{suffix}";
        }

        return slug;
    }

    private sealed record Manager(bool IsAdministrator, bool IsOwner);
}
