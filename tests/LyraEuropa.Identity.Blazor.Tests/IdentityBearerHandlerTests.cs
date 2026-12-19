using System.Net.Http.Json;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentityBearerHandlerTests
{
    private static readonly string OldToken = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly string NewToken = TestTokens.For("u1", "Ada", "ada@example.test", administrator: true);

    [Fact]
    public async Task Adds_the_bearer_token_and_the_current_organization()
    {
        var organization = Guid.NewGuid();
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        harness.SignIn(OldToken);
        harness.Services.GetRequiredService<CurrentOrganization>().Select(organization);

        using var response = await App(harness).GetAsync("projects", TestContext.Current.CancellationToken);

        var request = Assert.Single(server.Requests);
        Assert.Equal(OldToken, request.Bearer);
        Assert.Equal(organization.ToString(), request.Organization);
    }

    [Fact]
    public async Task A_401_renews_once_and_replays_the_request_with_its_body()
    {
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer((request, _) => Task.FromResult(Answer(request)));
        using var harness = new ClientHarness(server, clock);
        harness.SignIn(OldToken);

        using var response = await App(harness).PostAsJsonAsync("projects", new { Name = "Alpha" }, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var calls = server.Requests.ToArray();
        Assert.Equal(3, calls.Length);
        Assert.Equal(("/projects", OldToken), (calls[0].Path, calls[0].Bearer));
        Assert.Equal("/api/identity/session/refresh", calls[1].Path);
        Assert.Equal(("/projects", NewToken), (calls[2].Path, calls[2].Bearer));
        Assert.Equal(calls[0].Body, calls[2].Body);
        Assert.Contains("Alpha", calls[2].Body, StringComparison.Ordinal);

        HttpResponseMessage Answer(HttpRequestMessage request) => request.RequestUri!.AbsolutePath switch
        {
            "/api/identity/session/refresh" => FakeIdentityServer.Json(new AccessTokenResponse(NewToken, clock.GetUtcNow().AddMinutes(15))),
            _ when request.Headers.Authorization?.Parameter == NewToken => new HttpResponseMessage(HttpStatusCode.Created),
            _ => FakeIdentityServer.BearerChallenge(),
        };
    }

    [Fact]
    public async Task A_second_401_ends_the_session()
    {
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath == "/api/identity/session/refresh"
            ? FakeIdentityServer.Json(new AccessTokenResponse(NewToken, DateTimeOffset.MaxValue))
            : FakeIdentityServer.BearerChallenge()));
        using var harness = new ClientHarness(server);
        harness.SignIn(OldToken);

        using var response = await App(harness).GetAsync("projects", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.False(harness.Session.HasAccessToken);
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_403_is_returned_as_is_without_renewal()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.Forbidden);
        var server = harness.Server;
        harness.SignIn(OldToken);

        using var response = await App(harness).GetAsync("projects", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Single(server.Requests);
        Assert.True(harness.Session.HasAccessToken);
    }

    private static HttpClient App(ClientHarness harness) =>
        harness.Services.GetRequiredService<IHttpClientFactory>().CreateClient("App");
}
