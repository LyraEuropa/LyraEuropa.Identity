using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;

namespace LyraEuropa.Identity.Tests;

/// <summary>Every identity answer tells caches not to store it (tokens, profiles, refusals alike); application answers are left alone.</summary>
public sealed class CacheControlTests
{
    [Fact]
    public async Task A_sign_in_carrying_an_access_token_is_not_stored()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("token@example.test");

        var login = await host.LoginAsync("token@example.test");

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        AssertNoStore(login);
    }

    [Fact]
    public async Task A_refreshed_token_and_the_profile_are_not_stored()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("profile@example.test");

        var refresh = await host.RefreshAsync(session.Cookie);
        var me = await host.GetAsync(IdentityRoutes.Me, session.AccessToken);

        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        AssertNoStore(refresh);
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        AssertNoStore(me);
    }

    [Fact]
    public async Task An_empty_refresh_answer_is_not_stored()
    {
        await using var host = await StartAsync();

        var refresh = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, guard: true);

        Assert.Equal(HttpStatusCode.NoContent, refresh.StatusCode);
        AssertNoStore(refresh);
    }

    [Fact]
    public async Task Problem_answers_of_the_identity_endpoints_are_not_stored()
    {
        await using var host = await StartAsync();

        var wrongPassword = await host.LoginAsync("nobody@example.test", "not-the-password");
        var missingGuard = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh);

        await AssertProblemAsync(wrongPassword, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        AssertNoStore(wrongPassword);
        await AssertProblemAsync(missingGuard, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        AssertNoStore(missingGuard);
    }

    [Fact]
    public async Task Refusals_written_by_the_authorization_middleware_on_identity_routes_are_not_stored()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("plain@example.test");

        var anonymous = await host.GetAsync(IdentityRoutes.Me);
        var notAdministrator = await host.GetAsync(IdentityRoutes.Users, session.AccessToken);

        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        AssertNoStore(anonymous);
        Assert.Equal(HttpStatusCode.Forbidden, notAdministrator.StatusCode);
        AssertNoStore(notAdministrator);
    }

    [Fact]
    public async Task A_rate_limited_answer_is_not_stored()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.RateLimiting.Enabled = true;
                options.RateLimiting.PermitLimit = 1;
                options.RateLimiting.Window = TimeSpan.FromMinutes(10);
            },
        });

        await host.LoginAsync("limited@example.test");
        var limited = await host.LoginAsync("limited@example.test");

        await AssertProblemAsync(limited, HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests);
        AssertNoStore(limited);
    }

    [Fact]
    public async Task An_organization_refusal_answered_before_routing_is_not_stored_on_an_identity_route_only()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true });
        var session = await host.SignInAsync("outsider@example.test");
        var unknownOrganization = Guid.NewGuid();

        var identityRoute = await host.SendAsync(HttpMethod.Get, IdentityRoutes.Me, accessToken: session.AccessToken, organization: unknownOrganization);
        var applicationRoute = await host.SendAsync(HttpMethod.Get, "/app/current-organization", accessToken: session.AccessToken, organization: unknownOrganization);

        await AssertProblemAsync(identityRoute, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        AssertNoStore(identityRoute);
        await AssertProblemAsync(applicationRoute, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Null(applicationRoute.Headers.CacheControl);
    }

    [Fact]
    public async Task An_unknown_route_below_the_identity_prefix_is_not_stored()
    {
        await using var host = await StartAsync();

        var unknown = await host.GetAsync("no-such-identity-route");

        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        AssertNoStore(unknown);
    }

    [Fact]
    public async Task Application_answers_keep_their_own_caching()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("app@example.test");

        var allowed = await host.GetAsync("/app/current-organization", session.AccessToken);
        var refused = await host.GetAsync("/app/reports");
        var unknown = await host.GetAsync("/app/no-such-route");

        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        Assert.Null(allowed.Headers.CacheControl);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Null(refused.Headers.CacheControl);
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Null(unknown.Headers.CacheControl);
    }

    [Fact]
    public async Task Nothing_is_marked_when_the_identity_endpoints_are_not_mapped()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await using var app = Build(new HostSettings(), connection, TimeProvider.System, null);
        await app.StartAsync(TestContext.Current.CancellationToken);

        var response = await app.GetTestClient().GetAsync($"{Prefix}/{IdentityRoutes.Features}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Null(response.Headers.CacheControl);
        await app.StopAsync(TestContext.Current.CancellationToken);
    }

    private static void AssertNoStore(HttpResponseMessage response)
    {
        var cacheControl = response.Headers.CacheControl;
        Assert.NotNull(cacheControl);
        Assert.Equal("no-store", cacheControl.ToString());
    }
}
