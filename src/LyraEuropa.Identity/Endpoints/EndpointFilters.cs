using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>Filters shared by the identity endpoints.</summary>
internal static class EndpointFilters
{
    /// <summary>Limits the endpoint per remote address when rate limiting is on.</summary>
    public static RouteHandlerBuilder WithIdentityRateLimit(this RouteHandlerBuilder builder, string endpoint) =>
        builder.AddEndpointFilter(async (context, next) =>
        {
            var limiter = context.HttpContext.RequestServices.GetRequiredService<IdentityRateLimiter>();
            return !limiter.Enabled || limiter.TryAcquire(endpoint, context.HttpContext)
                ? await next(context).ConfigureAwait(false)
                : ProblemResults.From(IdentityErrors.TooManyRequests);
        });

    /// <summary>Refuses the endpoint, before it runs, to a principal viewing the application as another user.</summary>
    public static TBuilder WithoutImpersonation<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder =>
        builder.AddEndpointFilter(async (context, next) =>
            context.HttpContext.User.IsIdentityImpersonation()
                ? ProblemResults.From(IdentityErrors.ImpersonationRestricted)
                : await next(context).ConfigureAwait(false));

    /// <summary>Requires the session guard header, which a cross-site form cannot send without a CORS preflight.</summary>
    public static RouteHandlerBuilder WithSessionGuard(this RouteHandlerBuilder builder) =>
        builder.AddEndpointFilter(async (context, next) =>
            context.HttpContext.Request.Headers.ContainsKey(IdentityRoutes.SessionGuardHeader)
                ? await next(context).ConfigureAwait(false)
                : ProblemResults.From(IdentityErrors.Validation($"The {IdentityRoutes.SessionGuardHeader} header is required.")));
}
