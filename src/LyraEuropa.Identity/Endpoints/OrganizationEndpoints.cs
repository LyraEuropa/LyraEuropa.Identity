using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>
/// Organizations of the signed-in user and their members; answers feature_disabled when organizations are off. Creating an organization and
/// adding, removing or changing the roles of a member answer impersonation_restricted while viewing the application as another user: the
/// actor would act on organizations with the target's rights and in the target's name. Adding a member answers 204 with no body whether
/// or not an account uses the address, so that route tells nobody which addresses have an account.
/// </summary>
internal static class OrganizationEndpoints
{
    public static void Map(RouteGroupBuilder group)
    {
        var organizations = group.MapGroup(string.Empty).RequireAuthorization(LyraIdentityDefaults.SignedInPolicy)
            .AddEndpointFilter(async (context, next) =>
                context.HttpContext.RequestServices.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.Organizations.Enabled
                    ? await next(context).ConfigureAwait(false)
                    : ProblemResults.From(IdentityErrors.FeatureDisabled));
        organizations.MapGet(IdentityRoutes.Organizations, async (ClaimsPrincipal user, UserProfiles profiles, CancellationToken cancellationToken) =>
            TypedResults.Ok(await profiles.MembershipsAsync(CurrentUser.Id(user), cancellationToken).ConfigureAwait(false)));
        organizations.MapPost(IdentityRoutes.Organizations, async (ClaimsPrincipal user, CreateOrganizationRequest? request, OrganizationService service, CancellationToken cancellationToken) =>
            ProblemResults.From(await service.CreateAsync(CurrentUser.Id(user), request, cancellationToken).ConfigureAwait(false), created => TypedResults.Created((string?)null, created)))
            .WithoutImpersonation();
        organizations.MapGet(IdentityRoutes.OrganizationMembers, async (Guid organizationId, ClaimsPrincipal user, OrganizationService service, CancellationToken cancellationToken) =>
            ProblemResults.From(await service.ListMembersAsync(CurrentUser.Id(user), organizationId, cancellationToken).ConfigureAwait(false), TypedResults.Ok));
        organizations.MapPost(IdentityRoutes.OrganizationMembers, async (
            Guid organizationId, ClaimsPrincipal user, AddOrganizationMemberRequest? request, OrganizationService service, CancellationToken cancellationToken) =>
            ProblemResults.From(await service.AddMemberAsync(CurrentUser.Id(user), organizationId, request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent))
            .WithoutImpersonation();
        organizations.MapDelete(IdentityRoutes.OrganizationMember, async (
            Guid organizationId, Guid userId, ClaimsPrincipal user, OrganizationService service, CancellationToken cancellationToken) =>
            ProblemResults.From(await service.RemoveMemberAsync(CurrentUser.Id(user), organizationId, userId, cancellationToken).ConfigureAwait(false), TypedResults.NoContent))
            .WithoutImpersonation();
    }
}
