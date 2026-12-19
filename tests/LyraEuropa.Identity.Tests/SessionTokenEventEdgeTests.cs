using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace LyraEuropa.Identity.Tests;

/// <summary>Bearer events: a well signed token without its user or session, and refusals on a response already started.</summary>
public sealed class SessionTokenEventEdgeTests
{
    private const string StartedThenForbidden = "/app/started-then-forbidden";

    [Fact]
    public async Task A_well_signed_token_without_a_session_is_refused_as_an_expired_session()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("no-sid@example.test");

        var response = await host.GetAsync(IdentityRoutes.Me, Forge(host, new() { [IdentityClaimTypes.UserId] = session.UserId.ToString() }));

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal("Bearer", response.Headers.WwwAuthenticate.Single().Scheme);
    }

    [Fact]
    public async Task A_well_signed_token_naming_an_open_session_but_no_user_is_refused_as_an_expired_session()
    {
        await using var host = await StartAsync();
        await host.SignInAsync("no-sub@example.test");
        var sessionId = await host.WithDbAsync(db => db.Set<LyraSession>().Select(session => session.Id).SingleAsync(TestContext.Current.CancellationToken));

        var response = await host.GetAsync(IdentityRoutes.Me, Forge(host, new() { [IdentityClaimTypes.SessionId] = sessionId.ToString() }));

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task The_control_token_forged_the_same_way_with_both_claims_is_accepted()
    {
        // Proves the two refusals above come from the missing claim, not from a forging mistake.
        await using var host = await StartAsync();
        var session = await host.SignInAsync("both-claims@example.test");
        var sessionId = await host.WithDbAsync(db => db.Set<LyraSession>().Select(row => row.Id).SingleAsync(TestContext.Current.CancellationToken));

        var response = await host.GetAsync(
            IdentityRoutes.Me, Forge(host, new() { [IdentityClaimTypes.UserId] = session.UserId.ToString(), [IdentityClaimTypes.SessionId] = sessionId.ToString() }));

        Assert.Equal(session.UserId, (await ReadAsync<UserProfile>(response)).Id);
    }

    [Fact]
    public async Task A_validated_context_without_a_principal_fails()
    {
        // The bearer handler always builds a principal; the event still refuses a context that has none.
        var context = new TokenValidatedContext(new DefaultHttpContext(), Scheme(), new JwtBearerOptions()) { Principal = null };

        await SessionTokenEvents.OnTokenValidatedAsync(context);

        Assert.Equal("The access token carries no user or session.", context.Result?.Failure?.Message);
    }

    [Fact]
    public async Task A_challenge_on_a_response_already_started_writes_nothing()
    {
        var http = new DefaultHttpContext();
        http.Features.Set<IHttpResponseFeature>(new StartedResponseFeature());
        var body = new MemoryStream();
        http.Response.Body = body;
        var context = new JwtBearerChallengeContext(http, Scheme(), new JwtBearerOptions(), new AuthenticationProperties());

        await SessionTokenEvents.OnChallengeAsync(context);

        Assert.False(context.Handled);
        Assert.False(http.Response.Headers.ContainsKey("WWW-Authenticate"));
        Assert.Equal(0, body.Length);
    }

    [Fact]
    public async Task A_refusal_on_a_response_already_started_leaves_the_response_as_the_endpoint_wrote_it()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Map = app => app.MapGet(StartedThenForbidden, async (HttpContext context) =>
            {
                await context.Response.WriteAsync("started", context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
                await context.ForbidAsync(LyraIdentityDefaults.AuthenticationScheme);
            }).RequireAuthorization(LyraIdentityDefaults.SignedInPolicy),
        });
        var session = await host.SignInAsync("started@example.test");

        var response = await host.GetAsync(StartedThenForbidden, session.AccessToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("started", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    private static AuthenticationScheme Scheme() => new(LyraIdentityDefaults.AuthenticationScheme, null, typeof(JwtBearerHandler));

    // Signed with the host key, issuer and audience, valid on the host clock: only the claims differ from a token the server issues.
    private static string Forge(IdentityTestHost host, Dictionary<string, object> claims)
    {
        var now = host.Time.GetUtcNow().UtcDateTime;
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "OmniEurope.Identity",
            Audience = "OmniEurope.Identity",
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            Claims = claims,
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKey)), SecurityAlgorithms.HmacSha256),
        });
    }

    private sealed class StartedResponseFeature : HttpResponseFeature
    {
        public override bool HasStarted => true;
    }
}
