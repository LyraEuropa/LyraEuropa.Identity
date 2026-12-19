using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity.Internal;

/// <summary>Checks a permission on one resource, for <c>IAuthorizationService.AuthorizeAsync(user, resource, requirement)</c>.</summary>
internal sealed class ResourcePermissionAuthorizationHandler(IIdentityAuthorization authorization, ICurrentOrganization organization)
    : AuthorizationHandler<IdentityPermissionRequirement, IdentityResource>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context, IdentityPermissionRequirement requirement, IdentityResource resource)
    {
        var userId = context.User.GetIdentityUserId();
        if (userId is not null && await authorization.HasPermissionAsync(userId.Value, requirement.Permission, organization.Id, resource).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}
