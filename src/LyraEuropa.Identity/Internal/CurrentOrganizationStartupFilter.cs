using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;

namespace LyraEuropa.Identity.Internal;

/// <summary>Puts the organization check at the start of the pipeline, so no application endpoint can be reached without it.</summary>
internal sealed class CurrentOrganizationStartupFilter : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.UseMiddleware<CurrentOrganizationMiddleware>();
        next(app);
    };
}
