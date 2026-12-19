using Microsoft.AspNetCore.Components.Authorization;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentitySessionTests
{
    private static readonly string FirstToken = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly string SecondToken = TestTokens.For("u1", "Ada Lovelace", "ada@example.test");

    [Fact]
    public async Task Concurrent_callers_share_one_renewal_request()
    {
        using var held = HeldAnswer.Renewal(FirstToken);
        var harness = held.Harness;
        var server = held.Server;

        var callers = Enumerable.Range(0, 5).Select(_ => harness.Session.GetAccessTokenAsync()).ToArray();
        // Every caller has asked before the server holds the one refresh request; it answers only then.
        await held.ReceivedAsync();
        held.Release();
        var tokens = await Task.WhenAll(callers);

        server.AssertRefreshes(1);
        Assert.All(tokens, token => Assert.Equal(FirstToken, token));
    }

    [Fact]
    public async Task A_renewal_answered_after_a_sign_out_does_not_sign_the_user_back_in()
    {
        using var held = HeldAnswer.Renewal(FirstToken);
        var harness = held.Harness;
        var server = held.Server;

        var pending = harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        // Signs out once the server holds the refresh request, never before the renewal has sent it.
        await held.ReceivedAsync();
        harness.Session.SignedOut();
        held.Release();
        var token = await pending;

        Assert.Null(token);
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task Renewal_sends_the_session_guard_header_and_no_bearer()
    {
        using var harness = HarnessAnswering(FirstToken);

        await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);

        var request = Assert.Single(harness.Server.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("/api/identity/session/refresh", request.Path);
        Assert.Equal("1", request.SessionGuard);
        Assert.Null(request.Bearer);
    }

    [Fact]
    public async Task Token_is_renewed_before_it_expires_without_any_caller()
    {
        var answers = new Queue<string>([FirstToken, SecondToken]);
        var clock = new TimerSignalClock();
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(answers.Dequeue(), clock.GetUtcNow().AddMinutes(15)))));
        using var harness = new ClientHarness(server, clock);

        Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, clock.TimersCreated);

        clock.Advance(TimeSpan.FromMinutes(14) - TimeSpan.FromSeconds(1));
        server.AssertRefreshes(1);

        clock.Advance(TimeSpan.FromSeconds(2));
        // Storing the renewed token schedules its own renewal: the second timer means the new token is held.
        await clock.TimerCreatedAsync(2);
        Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(2);
        Assert.Equal(2, clock.TimersCreated);
    }

    [Fact]
    public async Task A_background_renewal_that_cannot_reach_the_server_tries_again_shortly_and_keeps_the_token_meanwhile()
    {
        var clock = new TimerSignalClock();
        var server = new FakeIdentityServer((_, number) => number == 2
            ? throw new HttpRequestException("connection refused")
            : Task.FromResult(FakeIdentityServer.Json(new AccessTokenResponse(number == 1 ? FirstToken : SecondToken, clock.GetUtcNow().AddMinutes(15)))));
        using var harness = new ClientHarness(server, clock);

        Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));

        clock.Advance(TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(1));
        // The retry timer is created once the failed call has returned.
        await clock.TimerCreatedAsync(2);
        server.AssertRefreshes(2);
        Assert.True(harness.Session.HasAccessToken);

        // The retry waits ten seconds, not less.
        clock.Advance(TimeSpan.FromSeconds(9));
        server.AssertRefreshes(2);

        clock.Advance(TimeSpan.FromSeconds(1));
        // Storing the renewed token schedules its own renewal: the third timer means the new token is held.
        await clock.TimerCreatedAsync(3);
        Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(3);
        Assert.Equal(3, clock.TimersCreated);
    }

    [Fact]
    public async Task A_refused_renewal_ends_the_session_and_stops_asking_the_server()
    {
        using var harness = ClientHarness.RefusingRenewal(HttpStatusCode.Unauthorized);

        await harness.AssertNoTokenAndOneRenewalAsync();
    }

    [Fact]
    public async Task A_renewal_answered_without_a_session_leaves_the_visitor_anonymous_and_stops_asking_the_server()
    {
        // The server answers 204 when the browser holds no session cookie.
        using var harness = ClientHarness.Replying(HttpStatusCode.NoContent);
        var changes = harness.CountChanges();

        await harness.AssertNoTokenAndOneRenewalAsync();

        Assert.Equal(0, changes());
    }

    [Fact]
    public async Task Signing_in_after_a_refused_renewal_restores_the_session_and_raises_changed()
    {
        using var harness = ClientHarness.RefusingRenewal(HttpStatusCode.Unauthorized);
        var server = harness.Server;
        await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        var changes = harness.CountChanges();

        harness.SignIn(FirstToken);

        Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, changes());
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task Signing_out_forgets_the_token()
    {
        using var harness = HarnessAnswering(FirstToken);
        harness.SignIn(FirstToken);

        harness.Session.SignedOut();

        Assert.False(harness.Session.HasAccessToken);
        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Empty(harness.Server.Requests);
    }

    [Fact]
    public async Task A_renewal_that_changes_the_name_or_the_administrator_flag_shows_the_new_claims()
    {
        var answers = new Queue<string>([
            TestTokens.For("u1", "Ada", "ada@example.test", serial: 1),
            TestTokens.For("u1", "Ada Lovelace", "ada@example.test", administrator: true, serial: 2),
        ]);
        using var harness = HarnessAnswering(answers);
        var provider = harness.Services.GetRequiredService<AuthenticationStateProvider>();
        await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        Task<AuthenticationState>? changed = null;
        provider.AuthenticationStateChanged += state => changed = state;

        Assert.True(await harness.Session.RenewAsync());

        Assert.NotNull(changed);
        var user = (await changed).User;
        Assert.Equal("Ada Lovelace", user.Identity!.Name);
        Assert.True(user.HasClaim(IdentityClaimTypes.Administrator, "true"));
    }

    [Fact]
    public async Task A_renewal_with_the_same_claims_raises_no_change()
    {
        var answers = new Queue<string>([
            TestTokens.For("u1", "Ada", "ada@example.test", serial: 1),
            TestTokens.For("u1", "Ada", "ada@example.test", serial: 2),
        ]);
        using var harness = HarnessAnswering(answers);
        await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        var changes = harness.CountChanges();

        Assert.True(await harness.Session.RenewAsync());

        Assert.Equal(0, changes());
        Assert.Equal(TestTokens.For("u1", "Ada", "ada@example.test", serial: 2), await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
    }

    private static ClientHarness HarnessAnswering(Queue<string> tokens)
    {
        ClientHarness harness = null!;
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(tokens.Dequeue(), harness.Clock.GetUtcNow().AddMinutes(15)))));
        harness = new ClientHarness(server);
        return harness;
    }

    private static ClientHarness HarnessAnswering(string token)
    {
        ClientHarness harness = null!;
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(token, harness.Clock.GetUtcNow().AddMinutes(15)))));
        harness = new ClientHarness(server);
        return harness;
    }
}
