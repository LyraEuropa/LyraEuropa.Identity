using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>
/// Typed client of the impersonation routes. Starting and stopping swap the access token the session holds, so every page and every
/// authorized call shows at once what the user viewed as sees, then the actor's own view again.
/// </summary>
public sealed class IdentityImpersonationClient
{
    private readonly IdentityTransport _transport;
    private readonly IdentitySession _session;
    private readonly CurrentOrganization _organization;

    /// <summary>Creates the client.</summary>
    /// <param name="httpClientFactory">Factory of the identity HTTP clients.</param>
    /// <param name="session">The session whose access token is swapped.</param>
    /// <param name="organization">The current organization, set to the organization of the impersonation and cleared at the stop.</param>
    /// <param name="options">Client settings.</param>
    public IdentityImpersonationClient(
        IHttpClientFactory httpClientFactory, IdentitySession session, CurrentOrganization organization, IOptions<LyraIdentityClientOptions> options)
    {
        _transport = new IdentityTransport(httpClientFactory, options);
        _session = session;
        _organization = organization;
    }

    /// <summary>
    /// Views the application as another user. On success the session holds the target's access token and the current organization is the
    /// one named in the request (none when the request names none).
    /// </summary>
    /// <param name="request">Target, organization and reason.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IdentityCallResult<ImpersonationResponse>> StartAsync(StartImpersonationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var result = await _transport.SendAsync<ImpersonationResponse>(
            IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.Impersonation, request, cancellationToken).ConfigureAwait(false);
        if (result.Value is { } started)
        {
            _organization.Select(request.OrganizationId);
            _session.SignedIn(started.AccessToken, started.AccessTokenExpiresAt);
        }

        return result;
    }

    /// <summary>Stops viewing as another user. On success the session holds the actor's own access token and no organization is selected.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IdentityCallResult<AccessTokenResponse>> StopAsync(CancellationToken cancellationToken = default)
    {
        var result = await _transport.SendAsync<AccessTokenResponse>(
            IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.ImpersonationStop, null, cancellationToken).ConfigureAwait(false);
        if (result.Value is { } own)
        {
            _organization.Select(null);
            _session.SignedIn(own.AccessToken, own.ExpiresAt);
        }

        return result;
    }

    /// <summary>One page of the audit trail, newest first.</summary>
    /// <param name="organizationId">The organization whose records to list; required from an organization manager, who reads it only when the server allows organization managers to view as their members.</param>
    /// <param name="skip">Records to skip.</param>
    /// <param name="take">Records to return.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<PagedResult<ImpersonationRecord>>> ListAsync(Guid? organizationId, int skip, int take, CancellationToken cancellationToken = default)
    {
        var query = $"{IdentityRoutes.Impersonations}?skip={skip}&take={take}";
        if (organizationId is { } scope)
        {
            query += $"&organizationId={scope}";
        }

        return _transport.SendAsync<PagedResult<ImpersonationRecord>>(IdentityHttpClients.Authorized, HttpMethod.Get, query, null, cancellationToken);
    }
}
