using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>Wires the identity client of a bUnit context over a fake server that answers the account pages' routes.</summary>
internal static class PageServer
{
    private const string Prefix = "/api/identity/";

    /// <summary>
    /// Serves the routes answered by <paramref name="answer"/> (route relative to the identity prefix, null for "not served").
    /// A session refresh always succeeds, so the calls that need an access token get one; every other route answers 404.
    /// </summary>
    internal static FakeIdentityServer Use(BunitContext context, Func<HttpMethod, string, Task<HttpResponseMessage>?> answer)
    {
        var token = TestTokens.For("u1", "Ada", "ada@example.test");
        var server = new FakeIdentityServer((request, _) =>
        {
            var route = request.RequestUri!.AbsolutePath[Prefix.Length..];
            return answer(request.Method, route) ?? Task.FromResult(route == IdentityRoutes.Refresh
                ? FakeIdentityServer.Json(new AccessTokenResponse(token, DateTimeOffset.UtcNow.AddMinutes(15)))
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        });
        Attach(context, server);
        return server;
    }

    /// <summary>Wires the identity client of the context over the given fake server.</summary>
    internal static void Attach(BunitContext context, FakeIdentityServer server)
    {
        context.Services.AddLyraIdentityClient(options => options.ApiBaseAddress = ClientHarness.Api);
        context.Services.AddHttpClient(IdentityHttpClients.Session).ConfigurePrimaryHttpMessageHandler(() => server);
        context.Services.AddHttpClient(IdentityHttpClients.Authorized).ConfigurePrimaryHttpMessageHandler(() => server);
    }

    internal static Task<HttpResponseMessage> Answer(HttpResponseMessage response) => Task.FromResult(response);

    internal static Task<HttpResponseMessage> NoContent() => Answer(new HttpResponseMessage(HttpStatusCode.NoContent));

    internal static Task<HttpResponseMessage> Refused(HttpStatusCode status, string code) => Answer(FakeIdentityServer.Problem(status, code));

    internal static RecordedRequest SentTo(this FakeIdentityServer server, string route) =>
        Assert.Single(server.Requests, request => request.Path == Prefix + route);

    /// <summary>A response the test releases when it wants, to observe the page while the call is in flight.</summary>
    internal static TaskCompletionSource<HttpResponseMessage> Pending() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
