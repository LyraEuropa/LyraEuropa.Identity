using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Grants of one permission on one resource, available in the <see cref="IdentityAuthorizationMode.ResourcePermissions"/> mode.
/// Every operation works in the organization of the request (the organization header), or application-wide without one: a grant
/// made in an organization only counts in that organization and is listed and revoked with the same header.
/// </summary>
internal sealed class ResourceGrantService(IdentityDb db, ICurrentOrganization organization, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    private const int MaximumTypeLength = 100;
    private const int MaximumIdLength = 200;

    public async Task<Outcome<List<ResourcePermissionGrant>>> ListAsync(Guid userId, CancellationToken cancellationToken)
    {
        if (options.Value.AuthorizationMode != IdentityAuthorizationMode.ResourcePermissions)
        {
            return IdentityErrors.FeatureDisabled;
        }

        return await db.ResourceGrants.AsNoTracking().Where(grant => grant.UserId == userId && grant.OrganizationId == organization.Id)
            .OrderBy(grant => grant.ResourceType).ThenBy(grant => grant.ResourceId).ThenBy(grant => grant.Permission)
            .Select(grant => new ResourcePermissionGrant(grant.UserId, grant.ResourceType, grant.ResourceId, grant.Permission))
            .ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IdentityError?> GrantAsync(ResourcePermissionGrant? request, CancellationToken cancellationToken)
    {
        var invalid = Validate(request);
        if (invalid is not null)
        {
            return invalid;
        }

        if (!await db.Users.AnyAsync(user => user.Id == request!.UserId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.NotFound("No such user.");
        }

        if (organization.Id is { } organizationId
            && !await db.Members.AnyAsync(member => member.OrganizationId == organizationId && member.UserId == request!.UserId, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.Validation("The user is not a member of the organization.");
        }

        if (!await Matching(request!).AnyAsync(cancellationToken).ConfigureAwait(false))
        {
            db.ResourceGrants.Add(new LyraResourceGrant
            {
                Id = Guid.NewGuid(),
                UserId = request!.UserId,
                OrganizationId = organization.Id,
                ResourceType = request.ResourceType,
                ResourceId = request.ResourceId,
                Permission = request.Permission,
                CreatedAt = time.GetUtcNow().UtcDateTime,
            });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    public async Task<IdentityError?> RevokeAsync(ResourcePermissionGrant? request, CancellationToken cancellationToken)
    {
        var invalid = Validate(request);
        if (invalid is not null)
        {
            return invalid;
        }

        await Matching(request!).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    private IQueryable<LyraResourceGrant> Matching(ResourcePermissionGrant request) =>
        db.ResourceGrants.Where(grant => grant.UserId == request.UserId && grant.OrganizationId == organization.Id && grant.ResourceType == request.ResourceType
            && grant.ResourceId == request.ResourceId && grant.Permission == request.Permission);

    private IdentityError? Validate(ResourcePermissionGrant? request)
    {
        if (options.Value.AuthorizationMode != IdentityAuthorizationMode.ResourcePermissions)
        {
            return IdentityErrors.FeatureDisabled;
        }

        if (request is null || !IsValidPart(request.ResourceType, MaximumTypeLength) || !IsValidPart(request.ResourceId, MaximumIdLength))
        {
            return IdentityErrors.Validation("The resource type and identifier are required.");
        }

        return options.Value.Permissions.IsDeclared(request.Permission)
            ? null
            : IdentityErrors.Validation($"The permission '{request.Permission}' is not declared by the application.");
    }

    private static bool IsValidPart(string? value, int maximumLength) => !string.IsNullOrWhiteSpace(value) && value.Length <= maximumLength;
}
