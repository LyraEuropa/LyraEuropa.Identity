using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity.Internal;

/// <summary>Succeeds for an enabled administrator.</summary>
internal sealed class AdministratorAuthorizationHandler(IIdentityAuthorization authorization) : AuthorizationHandler<AdministratorRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, AdministratorRequirement requirement)
    {
        var userId = context.User.GetIdentityUserId();
        if (userId is not null && await authorization.IsAdministratorAsync(userId.Value).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}
