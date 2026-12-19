using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Endpoints;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Routing;

/// <summary>Maps the identity API.</summary>
public static class LyraIdentityEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps every identity endpoint below <paramref name="prefix"/> (routes of <see cref="IdentityRoutes"/>). The session cookie is
    /// scoped to <c>{prefix}/session</c>. Every answer below the prefix carries <c>Cache-Control: no-store</c>. Map it once per application.
    /// </summary>
    /// <param name="endpoints">Endpoint route builder, usually the web application.</param>
    /// <param name="prefix">Route prefix. Default: <see cref="IdentityRoutes.DefaultPrefix"/>.</param>
    /// <returns>The group of the identity endpoints, to add conventions (for example CORS).</returns>
    public static RouteGroupBuilder MapLyraIdentity(this IEndpointRouteBuilder endpoints, string prefix = IdentityRoutes.DefaultPrefix)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        var normalized = "/" + prefix.Trim('/');
        var state = endpoints.ServiceProvider.GetRequiredService<IdentityEndpointState>();
        state.Prefix = normalized;
        state.Mapped = true;

        // Every answer of these routes, refusals included, is marked Cache-Control: no-store (see IdentityNoStoreStartupFilter).
        var group = endpoints.MapGroup(normalized).WithMetadata(IdentityNoStoreMetadata.Instance);
        SessionEndpoints.Map(group);
        AccountEndpoints.Map(group);
        AdminEndpoints.Map(group);
        OrganizationEndpoints.Map(group);
        ImpersonationEndpoints.Map(group);
        return group;
    }
}
