using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>
/// Sends identity requests and reads the problem details <c>code</c> of failed answers. A server that cannot be reached gives
/// the <see cref="IdentityCallResult.Unreachable"/> code instead of an exception, so the pages show a message rather than fail.
/// </summary>
internal sealed class IdentityTransport(IHttpClientFactory httpClientFactory, IOptions<LyraIdentityClientOptions> options)
{
    public async Task<IdentityCallResult> SendAsync(string clientName, HttpMethod method, string route, object? body, CancellationToken cancellationToken)
    {
        using var response = await TrySendAsync(clientName, method, route, body, cancellationToken).ConfigureAwait(false);
        return response is null
            ? new IdentityCallResult(0, IdentityCallResult.Unreachable)
            : new IdentityCallResult(response.StatusCode, await ErrorCodeAsync(response, cancellationToken).ConfigureAwait(false));
    }

    public async Task<IdentityCallResult<T>> SendAsync<T>(string clientName, HttpMethod method, string route, object? body, CancellationToken cancellationToken)
    {
        using var response = await TrySendAsync(clientName, method, route, body, cancellationToken).ConfigureAwait(false);
        if (response is null)
        {
            return new IdentityCallResult<T>(0, IdentityCallResult.Unreachable, default);
        }

        var error = await ErrorCodeAsync(response, cancellationToken).ConfigureAwait(false);
        if (error is not null)
        {
            return new IdentityCallResult<T>(response.StatusCode, error, default);
        }

        // A success without a body (204, or an empty answer from a proxy) carries no value; a malformed body still throws.
        var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var value = string.IsNullOrWhiteSpace(text) ? default : JsonSerializer.Deserialize<T>(text, JsonSerializerOptions.Web);
        return new IdentityCallResult<T>(response.StatusCode, null, value);
    }

    // Null when no answer came: the server is down or the network is lost.
    private async Task<HttpResponseMessage?> TrySendAsync(string clientName, HttpMethod method, string route, object? body, CancellationToken cancellationToken)
    {
        try
        {
            return await SendRawAsync(clientName, method, route, body, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            return null;
        }
    }

    private async Task<HttpResponseMessage> SendRawAsync(string clientName, HttpMethod method, string route, object? body, CancellationToken cancellationToken)
    {
        var client = httpClientFactory.CreateClient(clientName);
        using var request = new HttpRequestMessage(method, options.Value.RouteUri(route));
        if (route.StartsWith(IdentityRoutes.Session + "/", StringComparison.Ordinal))
        {
            request.Headers.Add(IdentityRoutes.SessionGuardHeader, "1");
        }

        if (body is not null)
        {
            request.Content = JsonContent.Create(body, body.GetType());
        }

        return await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<string?> ErrorCodeAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
        {
            return null;
        }

        var fallback = $"http_{(int)response.StatusCode}";
        if (response.Content.Headers.ContentType?.MediaType is not ("application/problem+json" or "application/json"))
        {
            return fallback;
        }

        var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        return ReadCode(text) ?? fallback;
    }

    private static string? ReadCode(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("code", out var code)
                && code.ValueKind == JsonValueKind.String
                ? code.GetString()
                : null;
        }
        catch (JsonException)
        {
            // A malformed error body is still an error: the caller gets the HTTP status code instead.
            return null;
        }
    }
}
