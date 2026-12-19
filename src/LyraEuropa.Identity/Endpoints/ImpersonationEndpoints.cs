using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>
/// Start, stop and audit trail of impersonations. Every route needs a bearer token, which a browser never attaches on its own, so a
/// cross-site page cannot start or stop one; the actor and its session are read from that validated token only.
/// </summary>
internal static class ImpersonationEndpoints
{
    public static void Map(RouteGroupBuilder group)
    {
        var signedIn = group.MapGroup(string.Empty).RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);
        signedIn.MapPost(IdentityRoutes.Impersonation, StartAsync).WithoutImpersonation();
        signedIn.MapGet(IdentityRoutes.Impersonations, ListAsync).WithoutImpersonation();
        signedIn.MapPost(IdentityRoutes.ImpersonationStop, StopAsync);
    }

    private static async Task<IResult> StartAsync(
        ClaimsPrincipal user, StartImpersonationRequest? request, ImpersonationService impersonations, HttpContext context, CancellationToken cancellationToken) =>
        ProblemResults.From(
            await impersonations.StartAsync(
                CurrentUser.Id(user), CurrentUser.SessionId(user), request, context.Connection.RemoteIpAddress?.ToString(), cancellationToken).ConfigureAwait(false),
            TypedResults.Ok);

    private static async Task<IResult> StopAsync(ClaimsPrincipal user, ImpersonationService impersonations, CancellationToken cancellationToken)
    {
        // The bearer validation accepted the token: an impersonation token names a running impersonation, its actor and its session.
        if (user.GetIdentityImpersonationId() is not { } impersonationId)
        {
            return ProblemResults.From(IdentityErrors.Validation("You are not viewing the application as another user."));
        }

        return ProblemResults.From(
            await impersonations.StopAsync(impersonationId, user.GetIdentityActorId()!.Value, CurrentUser.SessionId(user), cancellationToken).ConfigureAwait(false),
            TypedResults.Ok);
    }

    private static async Task<IResult> ListAsync(
        Guid? organizationId, int? skip, int? take, ClaimsPrincipal user, ImpersonationService impersonations, CancellationToken cancellationToken) =>
        ProblemResults.From(await impersonations.ListAsync(CurrentUser.Id(user), organizationId, skip, take, cancellationToken).ConfigureAwait(false), TypedResults.Ok);
}
