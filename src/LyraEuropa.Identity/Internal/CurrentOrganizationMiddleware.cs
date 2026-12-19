using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Reads the organization header, checks the signed-in user is a member (or an administrator) and answers 403 otherwise,
/// before any endpoint runs. Anonymous requests keep no organization.
/// </summary>
internal sealed class CurrentOrganizationMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, CurrentOrganization current, IIdentityAuthorization authorization, IOptions<LyraIdentityOptions> options)
    {
        if (!options.Value.Organizations.Enabled
            || !context.Request.Headers.TryGetValue(IdentityRoutes.OrganizationHeader, out var header)
            || string.IsNullOrWhiteSpace(header.ToString()))
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        if (!Guid.TryParse(header.ToString(), out var organizationId))
        {
            await ProblemResults.WriteAsync(context, IdentityErrors.Validation("The organization header is not an identifier.")).ConfigureAwait(false);
            return;
        }

        var authentication = await context.AuthenticateAsync(LyraIdentityDefaults.AuthenticationScheme).ConfigureAwait(false);
        var userId = authentication.Succeeded ? authentication.Principal.GetIdentityUserId() : null;
        if (userId is not null && !await IsAllowedAsync(authorization, userId.Value, organizationId, context.RequestAborted).ConfigureAwait(false))
        {
            await ProblemResults.WriteAsync(context, IdentityErrors.Forbidden).ConfigureAwait(false);
            return;
        }

        current.Id = userId is null ? null : organizationId;
        await next(context).ConfigureAwait(false);
    }

    private static async Task<bool> IsAllowedAsync(IIdentityAuthorization authorization, Guid userId, Guid organizationId, CancellationToken cancellationToken) =>
        await authorization.IsMemberAsync(userId, organizationId, cancellationToken).ConfigureAwait(false)
        || await authorization.IsAdministratorAsync(userId, cancellationToken).ConfigureAwait(false);
}
