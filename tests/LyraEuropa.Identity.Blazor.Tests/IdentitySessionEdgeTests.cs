using System.Text;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentitySessionEdgeTests
{
    private static readonly string FirstToken = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly string SecondToken = TestTokens.For("u1", "Ada Lovelace", "ada@example.test");

    [Fact]
    public async Task A_token_that_expires_within_the_renewal_margin_is_renewed_at_once_without_any_caller()
    {
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(SecondToken, clock.GetUtcNow().AddMinutes(15)))));
        using var harness = new ClientHarness(server, clock);
        var context = new IdentitySessionManualContext();

        // 30 seconds left, less than the 60-second renewal margin: the renewal is due now, not in the past.
        context.Capture(() => harness.Session.SignedIn(FirstToken, clock.GetUtcNow().AddSeconds(30)));
        Assert.Equal(1, context.Pending);
        Assert.Empty(server.Requests);
        context.RunPending();

        server.AssertRefreshes(1);
        Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);
    }

    [Fact]
    public void A_background_renewal_of_an_expired_token_that_cannot_reach_the_server_is_not_retried()
    {
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer((_, _) => throw new HttpRequestException("connection refused"));
        using var harness = new ClientHarness(server, clock);
        var context = new IdentitySessionManualContext();

        context.Capture(() => harness.Session.SignedIn(FirstToken, clock.GetUtcNow().AddSeconds(-1)));
        context.RunPending();
        server.AssertRefreshes(1);

        // A retry would be due 10 seconds later; the expired token is not worth one.
        AdvanceAndRun(harness, context, TimeSpan.FromSeconds(10), steps: 6);
        server.AssertRefreshes(1);
    }

    [Fact]
    public void A_background_renewal_that_fails_after_a_sign_out_is_not_retried()
    {
        var release = new TaskCompletionSource();
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer(async (_, _) =>
        {
            await release.Task;
            return FakeIdentityServer.Json(new AccessTokenResponse(SecondToken, clock.GetUtcNow().AddMinutes(15)));
        });
        using var harness = new ClientHarness(server, clock);
        var context = new IdentitySessionManualContext();
        harness.Session.SignedIn(FirstToken, clock.GetUtcNow().AddMinutes(15));

        AdvanceAndRun(harness, context, TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(1), steps: 1);
        server.AssertRefreshes(1);
        harness.Session.SignedOut();
        release.SetException(new HttpRequestException("connection refused"));

        AdvanceAndRun(harness, context, TimeSpan.FromSeconds(10), steps: 6);
        server.AssertRefreshes(1);
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task A_refused_renewal_of_a_held_token_ends_the_session_and_publishes_an_anonymous_user()
    {
        using var harness = ClientHarness.RefusingRenewal(HttpStatusCode.Unauthorized);
        var server = harness.Server;
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();
        harness.SignIn(FirstToken);
        Task<AuthenticationState>? published = null;
        provider.AuthenticationStateChanged += state => published = state;
        var changes = harness.CountChanges();

        Assert.False(await harness.Session.RenewAsync());

        Assert.Equal(1, changes());
        Assert.False(harness.Session.HasAccessToken);
        Assert.NotNull(published);
        Assert.False((await published).User.Identity?.IsAuthenticated);
        Assert.Null(await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_refused_renewal_ends_a_held_session_even_when_nothing_listens_to_the_session()
    {
        using var harness = ClientHarness.RefusingRenewal(HttpStatusCode.Forbidden);
        var server = harness.Server;
        using var session = new IdentitySession(
            harness.Services.GetRequiredService<IHttpClientFactory>(),
            harness.Services.GetRequiredService<IOptions<LyraIdentityClientOptions>>(),
            harness.Clock);
        session.SignedIn(FirstToken, harness.Clock.GetUtcNow().AddMinutes(15));

        Assert.False(await session.RenewAsync());

        Assert.False(session.HasAccessToken);
        Assert.Null(await session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_renewal_answered_without_a_token_fails_and_keeps_the_current_token()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("null", Encoding.UTF8, "application/json") }));
        using var harness = new ClientHarness(server);
        harness.SignIn(FirstToken);
        var changes = harness.CountChanges();

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => harness.Session.RenewAsync());

        Assert.Contains("no access token", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, changes());
        Assert.Equal(FirstToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_renewal_answered_after_a_sign_out_drops_its_token_and_the_session_stays_closed()
    {
        using var held = HeldAnswer.Renewal(FirstToken);
        var harness = held.Harness;
        var server = held.Server;
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();

        var pending = harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken);
        await held.ReceivedAsync();
        harness.Session.SignedOut();
        var changes = harness.CountChanges();
        held.Release();

        Assert.Null(await pending);
        await harness.AssertStaysSignedOutAsync(provider, changes, refreshes: 1);
    }

    [Fact]
    public async Task A_session_built_without_the_api_address_refuses_to_renew_and_sends_nothing()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        var factory = harness.Services.GetRequiredService<IHttpClientFactory>();
        using var session = new IdentitySession(factory, Options.Create(new LyraIdentityClientOptions()), harness.Clock);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.GetAccessTokenAsync(TestContext.Current.CancellationToken));

        Assert.Contains(nameof(LyraIdentityClientOptions.ApiBaseAddress), error.Message, StringComparison.Ordinal);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Signing_in_and_out_publishes_the_matching_authentication_state()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();
        var published = new List<Task<AuthenticationState>>();
        provider.AuthenticationStateChanged += published.Add;

        harness.SignIn(FirstToken);
        harness.Session.SignedOut();

        Assert.Equal(2, published.Count);
        Assert.Equal("Ada", (await published[0]).User.Identity?.Name);
        Assert.False((await published[1]).User.Identity?.IsAuthenticated);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task A_disposed_authentication_state_provider_no_longer_follows_the_session()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        var provider = new IdentityAuthenticationStateProvider(harness.Session);
        var published = 0;
        provider.AuthenticationStateChanged += _ => published++;

        provider.Dispose();
        harness.SignIn(FirstToken);

        Assert.Equal(0, published);
        Assert.Equal("Ada", (await provider.GetAuthenticationStateAsync()).User.Identity?.Name);
    }

    [Fact]
    public async Task A_sign_out_that_lands_before_a_renewal_resumes_from_its_yield_keeps_the_session_closed()
    {
        var clock = ClientHarness.NewClock();
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(FirstToken, clock.GetUtcNow().AddMinutes(15)))));
        using var harness = new ClientHarness(server, clock);
        using var scope = harness.Services.CreateScope();
        var provider = scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>();
        var context = new IdentitySessionManualContext();

        // The renewal is started, then held at its yield: it has not run a single line of its request yet.
        var renewal = context.Capture(() => harness.Session.RenewAsync());
        Assert.Equal(1, context.Pending);
        Assert.Empty(server.Requests);
        harness.Session.SignedOut();
        var changes = harness.CountChanges();
        context.RunPending();

        Assert.False(await renewal);
        server.AssertRefreshes(1);
        await harness.AssertStaysSignedOutAsync(provider, changes, refreshes: 1);
    }

    [Fact]
    public async Task A_renewal_refused_after_a_sign_in_keeps_the_token_of_that_sign_in()
    {
        using var held = HeldAnswer.RefusedRenewal();
        var harness = held.Harness;
        var server = held.Server;

        var pending = harness.Session.RenewAsync();
        await held.ReceivedAsync();
        harness.SignIn(SecondToken);
        var changes = harness.CountChanges();
        held.Release();

        Assert.False(await pending);
        Assert.True(harness.Session.HasAccessToken);
        Assert.Equal(0, changes());
        Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_renewal_answered_after_a_sign_in_drops_its_older_token()
    {
        using var held = HeldAnswer.Renewal(FirstToken);
        var harness = held.Harness;
        var server = held.Server;

        var pending = harness.Session.RenewAsync();
        await held.ReceivedAsync();
        harness.Session.SignedIn(SecondToken, harness.Clock.GetUtcNow().AddMinutes(15));
        var changes = harness.CountChanges();
        held.Release();

        Assert.False(await pending);
        Assert.Equal(0, changes());
        Assert.Equal(SecondToken, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);
    }

    [Fact]
    public void A_background_renewal_that_fails_after_the_session_is_disposed_is_not_retried()
    {
        // The application shuts down while the renewal is on the wire, then the server turns out unreachable.
        using var harness = StartDisposingOnRenewal(_ => throw new HttpRequestException("connection refused"));
        var server = harness.Server;
        var context = new IdentitySessionManualContext();
        harness.SignIn(FirstToken);

        AdvanceAndRun(harness, context, TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(1), steps: 1);
        server.AssertRefreshes(1);

        // A retry would be due 10 seconds later; a disposed session never calls the server again.
        AdvanceAndRun(harness, context, TimeSpan.FromSeconds(10), steps: 6);
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_background_renewal_that_succeeds_after_the_session_is_disposed_schedules_no_further_renewal()
    {
        using var harness = StartDisposingOnRenewal(clock => Task.FromResult(
            FakeIdentityServer.Json(new AccessTokenResponse(SecondToken, clock.GetUtcNow().AddMinutes(15)))));
        var server = harness.Server;
        var session = harness.Session;
        var context = new IdentitySessionManualContext();
        harness.SignIn(FirstToken);

        AdvanceAndRun(harness, context, TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(1), steps: 1);
        // Shares the renewal if it is still answering, or reads the token it stored.
        Assert.Equal(SecondToken, await session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        server.AssertRefreshes(1);

        // The new token would be renewed 14 minutes later; a disposed session never calls the server again.
        AdvanceAndRun(harness, context, TimeSpan.FromMinutes(1), steps: 15);
        server.AssertRefreshes(1);
    }

    [Fact]
    public async Task A_refused_renewal_cancels_the_renewal_scheduled_for_the_token_it_ended()
    {
        using var harness = ClientHarness.RefusingRenewal(HttpStatusCode.Unauthorized);
        var server = harness.Server;
        var context = new IdentitySessionManualContext();
        harness.SignIn(FirstToken);

        Assert.False(await harness.Session.RenewAsync());
        server.AssertRefreshes(1);

        // The renewal scheduled for the ended token was due 14 minutes after the sign-in.
        AdvanceAndRun(harness, context, TimeSpan.FromMinutes(1), steps: 15);
        server.AssertRefreshes(1);
        Assert.False(harness.Session.HasAccessToken);
    }

    // A harness whose server disposes the session before it answers the renewal.
    private static ClientHarness StartDisposingOnRenewal(Func<TimeProvider, Task<HttpResponseMessage>> answer)
    {
        ClientHarness? harness = null;
        var server = new FakeIdentityServer((_, _) =>
        {
            harness!.Session.Dispose();
            return answer(harness.Clock);
        });
        harness = new ClientHarness(server);
        return harness;
    }

    // Moves the fake clock in steps and runs, on the test thread, every renewal a timer started.
    private static void AdvanceAndRun(ClientHarness harness, IdentitySessionManualContext context, TimeSpan step, int steps)
    {
        for (var index = 0; index < steps; index++)
        {
            context.Capture(() => harness.Clock.Advance(step));
            context.RunPending();
        }
    }
}
