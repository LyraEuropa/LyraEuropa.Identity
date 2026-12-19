using System.Collections.Concurrent;
using System.Net.Http.Json;
using System.Text;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>Answers the identity routes from a function and records every request it receives.</summary>
internal sealed class FakeIdentityServer : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, int, Task<HttpResponseMessage>> _answer;
    private int _count;

    public FakeIdentityServer(Func<HttpRequestMessage, int, Task<HttpResponseMessage>> answer) => _answer = answer;

    public ConcurrentQueue<RecordedRequest> Requests { get; } = new();

    public int CountFor(string pathEnd) => Requests.Count(request => request.Path.EndsWith(pathEnd, StringComparison.Ordinal));

    /// <summary>Asserts how many session renewals reached the server.</summary>
    public void AssertRefreshes(int expected) => Assert.Equal(expected, CountFor("/session/refresh"));

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        Requests.Enqueue(new RecordedRequest(
            request.Method,
            request.RequestUri!.AbsolutePath,
            request.Headers.Authorization?.Parameter,
            request.Headers.TryGetValues("X-Identity-Session", out var guard) ? guard.Single() : null,
            request.Headers.TryGetValues("X-Organization-Id", out var organization) ? organization.Single() : null,
            body));
        var number = Interlocked.Increment(ref _count);
        var response = await _answer(request, number);
        response.RequestMessage = request;
        return response;
    }

    internal static HttpResponseMessage Json<T>(T value, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = JsonContent.Create(value) };

    // What the server bearer authentication answers to a refused token.
    internal static HttpResponseMessage BearerChallenge()
    {
        var response = Problem(HttpStatusCode.Unauthorized, "session_expired");
        response.Headers.WwwAuthenticate.Add(new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer"));
        return response;
    }

    internal static HttpResponseMessage Problem(HttpStatusCode status, string code) =>
        new(status) { Content = new StringContent($$"""{"status":{{(int)status}},"code":"{{code}}"}""", Encoding.UTF8, "application/problem+json") };
}

internal sealed record RecordedRequest(HttpMethod Method, string Path, string? Bearer, string? SessionGuard, string? Organization, string? Body);
