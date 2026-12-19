using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Marks every identity answer <c>Cache-Control: no-store</c> (tokens, profiles and refusals alike, RFC 6749 section 5.1). The header is set
/// when the answer starts, so it also covers the refusals written by the authentication and authorization middleware and by the
/// organization check, which runs before routing. Answers of the application's own endpoints are left alone.
/// </summary>
internal sealed class IdentityNoStoreStartupFilter(IdentityEndpointState endpoints) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use((context, nextMiddleware) =>
        {
            context.Response.OnStarting(MarkAsync, context);
            return nextMiddleware(context);
        });
        next(app);
    };

    private Task MarkAsync(object state)
    {
        var context = (HttpContext)state;
        if (IsIdentityAnswer(context))
        {
            context.Response.Headers.CacheControl = "no-store";
        }

        return Task.CompletedTask;
    }

    private bool IsIdentityAnswer(HttpContext context)
    {
        var endpoint = context.GetEndpoint();

        // No endpoint: the answer was written before routing (the organization check) or no route matched, so the path tells.
        return endpoint is null
            ? endpoints.Mapped && context.Request.Path.StartsWithSegments(endpoints.Prefix)
            : endpoint.Metadata.GetMetadata<IdentityNoStoreMetadata>() is not null;
    }
}
