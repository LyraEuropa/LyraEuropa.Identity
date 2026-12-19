using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity.Internal;

/// <summary>Checks an endpoint permission in the current organization, without a resource.</summary>
internal sealed class PermissionAuthorizationHandler(IIdentityAuthorization authorization, ICurrentOrganization organization)
    : AuthorizationHandler<IdentityPermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, IdentityPermissionRequirement requirement)
    {
        // A resource check is answered by ResourcePermissionAuthorizationHandler.
        if (context.Resource is IdentityResource)
        {
            return;
        }

        var userId = context.User.GetIdentityUserId();
        if (userId is not null && await authorization.HasPermissionAsync(userId.Value, requirement.Permission, organization.Id).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}
