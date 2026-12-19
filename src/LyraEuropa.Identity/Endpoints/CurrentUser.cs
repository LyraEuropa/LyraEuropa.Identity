using System.Security.Claims;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>The user of an endpoint protected by the signed-in policy.</summary>
internal static class CurrentUser
{
    public static Guid Id(ClaimsPrincipal principal) =>
        principal.GetIdentityUserId() ?? throw new InvalidOperationException("The endpoint requires a signed-in user.");

    public static Guid SessionId(ClaimsPrincipal principal) =>
        principal.GetIdentitySessionId() ?? throw new InvalidOperationException("The endpoint requires a signed-in user.");
}
