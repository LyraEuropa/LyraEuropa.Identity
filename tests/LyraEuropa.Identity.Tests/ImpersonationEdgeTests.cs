using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using LyraEuropa.Identity.Endpoints;
using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>Forged tokens, races and the claim readers: the server decides from the database, never from what a request says.</summary>
public sealed class ImpersonationEdgeTests
{
    [Fact]
    public async Task The_audit_row_keeps_the_remote_address_of_the_start_request()
    {
        var settings = Settings();
        await using var host = await StartAsync(new HostSettings
        {
            Identity = settings.Identity,
            Map = app =>
            {
                // The test client has no remote address: this one stands for the connection's.
                app.Use((context, next) =>
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.23");
                    return next(context);
                });
                settings.Map!(app);
            },
        });
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();

        await host.ImpersonateAsync(admin, bob.UserId);

        Assert.Equal("198.51.100.23", (await host.SingleAuditRowAsync()).IpAddress);
    }

    [Fact]
    public async Task Tokens_signed_with_the_right_key_but_naming_another_impersonation_actor_or_target_are_refused()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var other = await host.SignInAdministratorAsync("other-admin@example.test");
        var started = await host.ImpersonateAsync(admin, bob.UserId);
        var real = started.AccessToken;

        string[] forged =
        [
            Forge(real, claims => claims[IdentityClaimTypes.Impersonation] = Guid.NewGuid().ToString()),
            Forge(real, claims => claims[IdentityClaimTypes.UserId] = carol.UserId.ToString()),
            Forge(real, claims => claims[IdentityClaimTypes.Actor] = Actor(other.UserId)),
            Forge(real, claims => claims.Remove(IdentityClaimTypes.Actor)),
            Forge(real, claims => claims.Remove(IdentityClaimTypes.Impersonation)),
            Forge(real, claims => claims[IdentityClaimTypes.Actor] = "not json"),
            Forge(carol.AccessToken, claims =>
            {
                claims[IdentityClaimTypes.Actor] = Actor(admin.UserId);
                claims[IdentityClaimTypes.Impersonation] = started.ImpersonationId.ToString();
            }),
        ];

        foreach (var token in forged)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, token)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(WhoAmI, Forge(real, _ => { }))).StatusCode);
    }

    [Fact]
    public async Task A_stopped_impersonation_signed_again_with_a_later_expiry_stays_refused()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);
        await host.PostAsync(IdentityRoutes.ImpersonationStop, null, started.AccessToken);

        var replayed = Forge(started.AccessToken, claims => claims["jti"] = Guid.NewGuid().ToString("N"));

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, replayed)).StatusCode);
    }

    [Fact]
    public async Task A_start_running_at_the_same_moment_from_the_same_session_replaces_the_first()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var sessionId = Guid.Parse(Payload(admin.AccessToken).GetProperty(IdentityClaimTypes.SessionId).GetString()!);

        var first = await host.WithServiceAsync<ImpersonationService, Outcome<ImpersonationResponse>>(service =>
            service.StartAsync(admin.UserId, sessionId, new StartImpersonationRequest(bob.UserId, null, Reason), "203.0.113.7", TestContext.Current.CancellationToken));
        var second = await host.WithServiceAsync<ImpersonationService, Outcome<ImpersonationResponse>>(service =>
            service.StartAsync(admin.UserId, sessionId, new StartImpersonationRequest(carol.UserId, null, Reason), new string('9', 80), TestContext.Current.CancellationToken));
        var rows = await host.AuditRowsAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, first.Value!.AccessToken)).StatusCode);
        Assert.Equal(carol.UserId, (await host.WhoAmIAsync(second.Value!.AccessToken)).UserId);
        Assert.Equal((ImpersonationEndReasons.Replaced, "203.0.113.7"), (rows[0].EndReason, rows[0].IpAddress));
        Assert.Equal((null, new string('9', ImpersonationService.MaximumIpAddressLength)), (rows[1].EndReason, rows[1].IpAddress));
    }

    [Fact]
    public async Task A_session_that_ended_before_the_start_or_an_actor_disabled_before_the_stop_gets_no_token()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var sessionId = Guid.Parse(Payload(admin.AccessToken).GetProperty(IdentityClaimTypes.SessionId).GetString()!);
        var started = await host.ImpersonateAsync(admin, bob.UserId);
        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == admin.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.IsDisabled, true), TestContext.Current.CancellationToken));
        await host.WithDbAsync(db => db.Set<LyraSession>().Where(session => session.Id == sessionId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.RevokedAt, DateTime.UtcNow), TestContext.Current.CancellationToken));

        var stop = await host.WithServiceAsync<ImpersonationService, Outcome<AccessTokenResponse>>(service =>
            service.StopAsync(started.ImpersonationId, admin.UserId, sessionId, TestContext.Current.CancellationToken));
        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == admin.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.IsDisabled, false), TestContext.Current.CancellationToken));
        var start = await host.WithServiceAsync<ImpersonationService, Outcome<ImpersonationResponse>>(service =>
            service.StartAsync(admin.UserId, sessionId, new StartImpersonationRequest(bob.UserId, null, Reason), null, TestContext.Current.CancellationToken));

        Assert.Equal(IdentityErrorCodes.SessionExpired, stop.Error!.Code);
        Assert.Equal(IdentityErrorCodes.SessionExpired, start.Error!.Code);
        Assert.Equal(ImpersonationEndReasons.Stopped, (await host.SingleAuditRowAsync()).EndReason);
    }

    [Fact]
    public void The_actor_and_impersonation_are_read_only_from_well_formed_claims_of_an_authenticated_principal()
    {
        var actorId = Guid.NewGuid();
        var impersonationId = Guid.NewGuid();
        var actor = $$"""{"sub":"{{actorId}}","email":"a@example.test","name":"A"}""";
        var impersonating = Principal(new Claim(IdentityClaimTypes.Actor, actor), new Claim(IdentityClaimTypes.Impersonation, impersonationId.ToString()));
        string[] malformedActors = ["not json", "[1]", """{"email":"a@example.test"}""", """{"sub":7}""", """{"sub":"not-a-guid"}"""];

        Assert.Equal(actorId, impersonating.GetIdentityActorId());
        Assert.Equal(impersonationId, impersonating.GetIdentityImpersonationId());
        Assert.True(impersonating.IsIdentityImpersonation());
        foreach (var malformed in malformedActors)
        {
            var principal = Principal(new Claim(IdentityClaimTypes.Actor, malformed));
            Assert.Null(principal.GetIdentityActorId());
            Assert.True(principal.IsIdentityImpersonation());
        }

        Assert.True(Principal(new Claim(IdentityClaimTypes.Impersonation, "x")).IsIdentityImpersonation());
        Assert.False(Principal().IsIdentityImpersonation());
        Assert.Null(Principal().GetIdentityActorId());
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity([new Claim(IdentityClaimTypes.Actor, actor)]));
        Assert.Null(unauthenticated.GetIdentityActorId());
        Assert.False(unauthenticated.IsIdentityImpersonation());
        Assert.Throws<InvalidOperationException>(() => CurrentUser.SessionId(Principal()));
        Assert.Throws<ArgumentNullException>(() => ((ClaimsPrincipal)null!).GetIdentityActorId());
    }

    [Fact]
    public void Refusing_impersonation_needs_an_endpoint_builder()
    {
        Assert.Throws<ArgumentNullException>(() => ((RouteHandlerBuilder)null!).RequireNoImpersonation());
    }

    private static ClaimsPrincipal Principal(params Claim[] claims) => new(new ClaimsIdentity(claims, "test"));
}
