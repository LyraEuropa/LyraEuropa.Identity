using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using LyraEuropa.Identity.Endpoints;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// How an access token is read: the not-before date on the injected clock, the bearer configuration that only touches its own scheme, the
/// signing key, and the claims an endpoint reads the user from.
/// </summary>
public sealed class TokenValidationEdgeTests
{
    private static readonly string[] RegisteredClaims = ["iss", "aud", "exp", "nbf", "iat"];

    [Fact]
    public async Task A_token_valid_only_from_a_later_date_is_refused_until_that_date_and_accepted_after()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("later@example.test");
        var now = host.Time.GetUtcNow().UtcDateTime;
        var later = Resign(session.AccessToken, notBefore: now.AddMinutes(5), expires: now.AddMinutes(10));

        var early = await host.GetAsync(IdentityRoutes.Me, later);
        host.Time.Advance(TimeSpan.FromMinutes(5));
        var onTime = await host.GetAsync(IdentityRoutes.Me, later);

        await AssertProblemAsync(early, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(session.UserId, (await ReadAsync<UserProfile>(onTime)).Id);
    }

    [Fact]
    public async Task A_token_without_a_not_before_date_is_accepted_within_its_lifetime()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("nonbf@example.test");
        var now = host.Time.GetUtcNow().UtcDateTime;
        var token = Resign(session.AccessToken, notBefore: null, expires: now.AddMinutes(1));

        var accepted = await host.GetAsync(IdentityRoutes.Me, token);
        host.Time.Advance(TimeSpan.FromMinutes(2));
        var expired = await host.GetAsync(IdentityRoutes.Me, token);

        Assert.Equal(session.UserId, (await ReadAsync<UserProfile>(accepted)).Id);
        await AssertProblemAsync(expired, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public void The_bearer_configuration_leaves_every_other_scheme_untouched()
    {
        var configure = new ConfigureIdentityJwtBearer(Options.Create(new LyraIdentityOptions { Jwt = { SigningKey = SigningKey } }), TimeProvider.System);
        var other = new JwtBearerOptions();
        var unnamed = new JwtBearerOptions();
        var own = new JwtBearerOptions();

        configure.Configure("OtherScheme", other);
        configure.Configure(unnamed);
        configure.Configure(LyraIdentityDefaults.AuthenticationScheme, own);

        foreach (var untouched in new[] { other, unnamed })
        {
            Assert.True(untouched.MapInboundClaims);
            Assert.Null(untouched.TokenValidationParameters.ValidIssuer);
            Assert.Null(untouched.TokenValidationParameters.IssuerSigningKey);
            Assert.Null(untouched.TokenValidationParameters.LifetimeValidator);
        }

        Assert.False(own.MapInboundClaims);
        Assert.Equal("OmniEurope.Identity", own.TokenValidationParameters.ValidIssuer);
        Assert.NotNull(own.TokenValidationParameters.LifetimeValidator);
    }

    [Fact]
    public void The_signing_key_is_the_utf8_bytes_of_the_configured_key_and_a_missing_key_gives_no_usable_key()
    {
        var key = AccessTokenIssuer.CreateKey(new IdentityJwtOptions { SigningKey = SigningKey });

        Assert.Equal(Encoding.UTF8.GetBytes(SigningKey), key.Key);
        Assert.ThrowsAny<ArgumentException>(() => AccessTokenIssuer.CreateKey(new IdentityJwtOptions { SigningKey = null }));
    }

    [Fact]
    public void The_user_and_session_are_read_only_from_an_authenticated_principal_with_identifier_claims()
    {
        var userId = Guid.NewGuid();
        var sessionId = Guid.NewGuid();
        Claim[] claims = [new(IdentityClaimTypes.UserId, userId.ToString()), new(IdentityClaimTypes.SessionId, sessionId.ToString())];
        var signedIn = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity(claims));
        var noIdentity = new ClaimsPrincipal();
        var notIdentifiers = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(IdentityClaimTypes.UserId, "not-a-guid"), new Claim(IdentityClaimTypes.SessionId, string.Empty)], "test"));
        var noClaims = new ClaimsPrincipal(new ClaimsIdentity([], "test"));

        Assert.Equal(userId, signedIn.GetIdentityUserId());
        Assert.Equal(sessionId, signedIn.GetIdentitySessionId());
        Assert.Equal(userId, CurrentUser.Id(signedIn));
        foreach (var principal in new[] { unauthenticated, noIdentity, notIdentifiers, noClaims })
        {
            Assert.Null(principal.GetIdentityUserId());
            Assert.Null(principal.GetIdentitySessionId());
            Assert.Throws<InvalidOperationException>(() => CurrentUser.Id(principal));
        }

        Assert.Throws<ArgumentNullException>(() => ((ClaimsPrincipal)null!).GetIdentityUserId());
    }

    // The claims of a real access token, signed again with the server key but with other validity dates.
    private static string Resign(string accessToken, DateTime? notBefore, DateTime expires)
    {
        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        var original = handler.ReadJsonWebToken(accessToken);
        var claims = original.Claims.Where(claim => !RegisteredClaims.Contains(claim.Type))
            .ToDictionary(claim => claim.Type, claim => (object)claim.Value, StringComparer.Ordinal);
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = original.Issuer,
            Audience = original.Audiences.Single(),
            IssuedAt = original.IssuedAt,
            NotBefore = notBefore,
            Expires = expires,
            Claims = claims,
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKey)), SecurityAlgorithms.HmacSha256),
        });
    }
}
