using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>
/// Adds the access token and the current organization to a request sent to the identity API's origin or to one of
/// <see cref="LyraIdentityClientOptions.TrustedOrigins"/>; any other address gets neither. When the server refuses the
/// token (401 with a <c>WWW-Authenticate: Bearer</c> challenge), the handler renews the token once and sends the request
/// again; a second refusal ends the session. A 401 without that challenge comes from the application itself and is
/// returned as is, never replayed.
/// </summary>
public sealed class IdentityBearerHandler : DelegatingHandler
{
    private readonly IdentitySession _session;
    private readonly CurrentOrganization _organization;
    private readonly LyraIdentityClientOptions _options;

    /// <summary>Creates the handler.</summary>
    /// <param name="session">The session that holds the token.</param>
    /// <param name="organization">The current organization.</param>
    /// <param name="options">Client settings: the trusted origins.</param>
    public IdentityBearerHandler(IdentitySession session, CurrentOrganization organization, IOptions<LyraIdentityClientOptions> options)
    {
        _session = session;
        _organization = organization;
        _options = options.Value;
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (!_options.IsTrusted(request.RequestUri))
        {
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        var token = await _session.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        var content = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        Prepare(request, token);
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (token is null || !IsBearerChallenge(response))
        {
            return response;
        }

        response.Dispose();
        if (!await _session.RenewAsync().WaitAsync(cancellationToken).ConfigureAwait(false))
        {
            return new HttpResponseMessage(HttpStatusCode.Unauthorized) { RequestMessage = request };
        }

        using var retry = Copy(request, content);
        Prepare(retry, await _session.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false));
        var second = await base.SendAsync(retry, cancellationToken).ConfigureAwait(false);
        if (IsBearerChallenge(second))
        {
            _session.SignedOut();
        }

        return second;
    }

    // The bearer authentication of the server answers a refused token with this challenge, before any endpoint runs.
    private static bool IsBearerChallenge(HttpResponseMessage response) =>
        response.StatusCode == HttpStatusCode.Unauthorized
        && response.Headers.WwwAuthenticate.Any(challenge => string.Equals(challenge.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase));

    private void Prepare(HttpRequestMessage request, string? token)
    {
        request.Headers.Authorization = token is null ? null : new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Remove(IdentityRoutes.OrganizationHeader);
        if (_organization.Id is { } organizationId)
        {
            request.Headers.Add(IdentityRoutes.OrganizationHeader, organizationId.ToString());
        }
    }

    private static HttpRequestMessage Copy(HttpRequestMessage request, byte[]? content)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri) { Version = request.Version };
        foreach (var header in request.Headers)
        {
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        foreach (var option in request.Options)
        {
            copy.Options.TryAdd(option.Key, option.Value);
        }

        if (content is not null)
        {
            copy.Content = new ByteArrayContent(content);
            foreach (var header in request.Content!.Headers)
            {
                copy.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        return copy;
    }
}
