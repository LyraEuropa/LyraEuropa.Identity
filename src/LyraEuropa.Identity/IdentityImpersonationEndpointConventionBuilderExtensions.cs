using Microsoft.AspNetCore.Builder;
using LyraEuropa.Identity.Endpoints;

namespace LyraEuropa.Identity.Routing;

/// <summary>Keeps the application's own sensitive endpoints out of reach of a user viewing the application as another one.</summary>
public static class IdentityImpersonationEndpointConventionBuilderExtensions
{
    /// <summary>
    /// Refuses the endpoint or group with 403 <c>impersonation_restricted</c> while the caller views the application as another user, for
    /// example credential, key or payment management. Minimal API endpoints and groups only; elsewhere check
    /// <see cref="IdentityClaimsPrincipalExtensions.IsIdentityImpersonation"/>.
    /// </summary>
    /// <typeparam name="TBuilder">Endpoint convention builder.</typeparam>
    /// <param name="builder">Endpoint or group to protect.</param>
    /// <returns>The same builder.</returns>
    public static TBuilder RequireNoImpersonation<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.WithoutImpersonation();
    }
}
