using System.Security.Claims;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ImpersonationClientTests
{
    private static readonly Guid Team = Guid.NewGuid();
    private static readonly DateTimeOffset Later = new(2026, 1, 1, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Starting_swaps_the_token_for_the_targets_and_works_in_the_named_organization()
    {
        var target = TestTokens.Impersonating("bob", "Bob", "bob@example.test", TestTokens.AdminActor);
        using var harness = new ClientHarness(new FakeIdentityServer((_, _) =>
            Task.FromResult(FakeIdentityServer.Json(new ImpersonationResponse(Guid.NewGuid(), target, Later, Later)))));
        harness.SignIn(TestTokens.For("admin", "Admin", "admin@example.test", administrator: true));
        var client = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityImpersonationClient>();

        var result = await client.StartAsync(new StartImpersonationRequest(Guid.NewGuid(), Team, "Ticket 7"), TestContext.Current.CancellationToken);

        Assert.True(result.Succeeded);
        Assert.Equal(target, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(Team, harness.Services.GetRequiredService<CurrentOrganization>().Id);
        var sent = harness.Server.SentTo(IdentityRoutes.Impersonation);
        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Contains("Ticket 7", sent.Body, StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.StartAsync(null!, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_refused_start_or_stop_keeps_the_token_and_the_organization()
    {
        using var harness = new ClientHarness(new FakeIdentityServer((_, _) =>
            Task.FromResult(FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden))));
        var own = TestTokens.For("admin", "Admin", "admin@example.test", administrator: true);
        harness.SignIn(own);
        harness.Services.GetRequiredService<CurrentOrganization>().Select(Team);
        var client = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityImpersonationClient>();

        var start = await client.StartAsync(new StartImpersonationRequest(Guid.NewGuid(), null, "Ticket 7"), TestContext.Current.CancellationToken);
        var stop = await client.StopAsync(TestContext.Current.CancellationToken);

        Assert.Equal(IdentityErrorCodes.Forbidden, start.ErrorCode);
        Assert.Equal(IdentityErrorCodes.Forbidden, stop.ErrorCode);
        Assert.Equal(own, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Equal(Team, harness.Services.GetRequiredService<CurrentOrganization>().Id);
    }

    [Fact]
    public async Task Stopping_gives_back_the_actors_token_and_no_organization()
    {
        var own = TestTokens.For("admin", "Admin", "admin@example.test", administrator: true);
        using var harness = new ClientHarness(new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Json(new AccessTokenResponse(own, Later)))));
        harness.SignIn(TestTokens.Impersonating("bob", "Bob", "bob@example.test", TestTokens.AdminActor));
        harness.Services.GetRequiredService<CurrentOrganization>().Select(Team);
        var client = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityImpersonationClient>();

        var result = await client.StopAsync(TestContext.Current.CancellationToken);

        Assert.True(result.Succeeded);
        Assert.Equal(own, await harness.Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Null(harness.Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Null(harness.Server.SentTo(IdentityRoutes.ImpersonationStop).Body);
    }

    [Fact]
    public async Task The_audit_trail_is_asked_for_one_page_and_optionally_one_organization()
    {
        var queries = new List<string>();
        using var harness = new ClientHarness(new FakeIdentityServer((request, _) =>
        {
            queries.Add(request.RequestUri!.PathAndQuery);
            return Task.FromResult(FakeIdentityServer.Json(new PagedResult<ImpersonationRecord>([], 0)));
        }));
        harness.SignIn(TestTokens.For("admin", "Admin", "admin@example.test", administrator: true));
        var client = harness.Services.CreateScope().ServiceProvider.GetRequiredService<IdentityImpersonationClient>();

        await client.ListAsync(null, 0, 25, TestContext.Current.CancellationToken);
        await client.ListAsync(Team, 25, 10, TestContext.Current.CancellationToken);

        Assert.Equal(
            [$"/api/identity/{IdentityRoutes.Impersonations}?skip=0&take=25", $"/api/identity/{IdentityRoutes.Impersonations}?skip=25&take=10&organizationId={Team}"],
            queries);
    }

    [Fact]
    public void The_actor_is_read_for_display_from_the_act_claim()
    {
        static ClaimsPrincipal With(string? actor) => new(new ClaimsIdentity(
            actor is null ? [] : [new Claim(IdentityClaimTypes.Actor, actor)], "test"));

        Assert.Null(ImpersonationClaims.ReadActor(With(null)));
        Assert.Equal(new ImpersonationActor("Admin", "admin@example.test"), ImpersonationClaims.ReadActor(With(TestTokens.AdminActor)));
        Assert.Equal(new ImpersonationActor(string.Empty, string.Empty), ImpersonationClaims.ReadActor(With("not json")));
        Assert.Equal(new ImpersonationActor(string.Empty, string.Empty), ImpersonationClaims.ReadActor(With("[1]")));
        Assert.Equal(new ImpersonationActor(string.Empty, string.Empty), ImpersonationClaims.ReadActor(With("{}")));
        Assert.Equal(new ImpersonationActor(string.Empty, "a@example.test"), ImpersonationClaims.ReadActor(With("""{"name":7,"email":"a@example.test"}""")));
        Assert.Throws<ArgumentNullException>(() => ImpersonationClaims.ReadActor(null!));
        Assert.Equal(
            "This action is not available while you view the application as another user.",
            IdentityMessages.Describe(IdentityErrorCodes.ImpersonationRestricted));
    }
}
