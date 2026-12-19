using System.Net.Http.Headers;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentityBearerHandlerEdgeTests
{
    private const string RefreshPath = "/api/identity/session/refresh";
    private static readonly string OldToken = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly string NewToken = TestTokens.For("u1", "Ada", "ada@example.test", administrator: true);
    private static readonly HttpRequestOptionsKey<string> Trace = new("trace");

    [Fact]
    public async Task A_refused_token_whose_renewal_is_refused_too_answers_401_without_replay_and_ends_the_session()
    {
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath == RefreshPath
            ? FakeIdentityServer.Problem(HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired)
            : FakeIdentityServer.BearerChallenge()));
        using var harness = new ClientHarness(server);
        harness.SignIn(OldToken);
        using var request = new HttpRequestMessage(HttpMethod.Get, "projects");

        using var response = await App(harness).SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Same(request, response.RequestMessage);
        Assert.Equal(["/projects", RefreshPath], server.Requests.Select(call => call.Path));
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task Without_a_session_a_trusted_request_loses_any_caller_authorization_and_a_challenge_is_not_replayed()
    {
        var organization = Guid.NewGuid();
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath == RefreshPath
            ? FakeIdentityServer.Problem(HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired)
            : FakeIdentityServer.BearerChallenge()));
        using var harness = new ClientHarness(server);
        harness.Services.GetRequiredService<CurrentOrganization>().Select(organization);
        using var request = new HttpRequestMessage(HttpMethod.Get, "projects");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "forged");

        using var response = await App(harness).SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var calls = server.Requests.ToArray();
        Assert.Equal([RefreshPath, "/projects"], calls.Select(call => call.Path));
        Assert.Null(calls[1].Bearer);
        Assert.Equal(organization.ToString(), calls[1].Organization);
    }

    [Fact]
    public async Task The_replayed_request_keeps_the_request_options_and_its_headers()
    {
        var clock = ClientHarness.NewClock();
        var replayed = new List<(string? Trace, string? Custom)>();
        var server = new FakeIdentityServer((request, _) =>
        {
            if (request.RequestUri!.AbsolutePath == RefreshPath)
            {
                return Task.FromResult(FakeIdentityServer.Json(new AccessTokenResponse(NewToken, clock.GetUtcNow().AddMinutes(15))));
            }

            replayed.Add((
                request.Options.TryGetValue(Trace, out var trace) ? trace : null,
                request.Headers.TryGetValues("X-Custom", out var custom) ? custom.Single() : null));
            return Task.FromResult(request.Headers.Authorization?.Parameter == NewToken
                ? new HttpResponseMessage(HttpStatusCode.OK)
                : FakeIdentityServer.BearerChallenge());
        });
        using var harness = new ClientHarness(server, clock);
        harness.Session.SignedIn(OldToken, clock.GetUtcNow().AddMinutes(15));
        using var request = new HttpRequestMessage(HttpMethod.Get, "projects");
        request.Options.Set(Trace, "abc");
        request.Headers.Add("X-Custom", "kept");

        using var response = await App(harness).SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([("abc", "kept"), ("abc", "kept")], replayed);
        Assert.Equal([OldToken, null, NewToken], server.Requests.Select(call => call.Bearer));
    }

    [Fact]
    public async Task A_bearer_challenge_from_an_untrusted_origin_neither_renews_nor_sends_the_token()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.BearerChallenge()));
        using var harness = new ClientHarness(server);
        harness.SignIn(OldToken);

        using var response = await App(harness).GetAsync(new Uri("https://evil.example.org/projects"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var call = Assert.Single(server.Requests);
        Assert.Null(call.Bearer);
        Assert.True(harness.Session.HasAccessToken);
    }

    [Theory]
    [InlineData("http://api.example.test/projects")]
    [InlineData("https://api.example.test.evil.example.org/projects")]
    [InlineData("https://evil.example.org/api.example.test/projects")]
    public async Task An_address_that_only_looks_like_the_api_origin_gets_no_token(string address)
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        harness.SignIn(OldToken);
        harness.Services.GetRequiredService<CurrentOrganization>().Select(Guid.NewGuid());

        using var response = await App(harness).GetAsync(new Uri(address), TestContext.Current.CancellationToken);

        var call = Assert.Single(server.Requests);
        Assert.Null(call.Bearer);
        Assert.Null(call.Organization);
    }

    [Fact]
    public async Task The_api_origin_is_matched_whatever_the_case_of_its_host()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        harness.SignIn(OldToken);

        using var response = await App(harness).GetAsync(new Uri("HTTPS://API.EXAMPLE.TEST/projects"), TestContext.Current.CancellationToken);

        Assert.Equal(OldToken, Assert.Single(server.Requests).Bearer);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("projects")]
    public async Task A_request_without_an_absolute_address_gets_no_token(string? address)
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        harness.SignIn(OldToken);
        var organization = harness.Services.GetRequiredService<CurrentOrganization>();
        organization.Select(Guid.NewGuid());
        var recorder = new RecordingHandler();
        var options = Options.Create(new LyraIdentityClientOptions { ApiBaseAddress = ClientHarness.Api });
        using var invoker = new HttpMessageInvoker(new IdentityBearerHandler(harness.Session, organization, options) { InnerHandler = recorder });
        using var request = new HttpRequestMessage { RequestUri = address is null ? null : new Uri(address, UriKind.Relative) };

        using var response = await invoker.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Same(request, recorder.Received);
        Assert.Null(request.Headers.Authorization);
        Assert.False(request.Headers.Contains(IdentityRoutes.OrganizationHeader));
        Assert.Empty(server.Requests);
    }

    private static HttpClient App(ClientHarness harness) =>
        harness.Services.GetRequiredService<IHttpClientFactory>().CreateClient("App");

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public HttpRequestMessage? Received { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Received = request;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
