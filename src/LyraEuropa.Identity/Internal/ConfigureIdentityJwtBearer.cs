using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Internal;

/// <summary>Validation of the access tokens: issuer, audience, HMAC SHA-256 key, lifetime on the injected clock, active session.</summary>
internal sealed class ConfigureIdentityJwtBearer(IOptions<LyraIdentityOptions> identity, TimeProvider time) : IConfigureNamedOptions<JwtBearerOptions>
{
    public void Configure(string? name, JwtBearerOptions options)
    {
        if (!string.Equals(name, LyraIdentityDefaults.AuthenticationScheme, StringComparison.Ordinal))
        {
            return;
        }

        var jwt = identity.Value.Jwt;
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = AccessTokenIssuer.CreateKey(jwt),
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = jwt.ClockSkew,
            LifetimeValidator = (notBefore, expires, _, parameters) => IsWithinLifetime(notBefore, expires, parameters.ClockSkew),
            NameClaimType = IdentityClaimTypes.Name,
        };
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = SessionTokenEvents.OnTokenValidatedAsync,
            OnChallenge = SessionTokenEvents.OnChallengeAsync,
            OnForbidden = SessionTokenEvents.OnForbiddenAsync,
        };
    }

    public void Configure(JwtBearerOptions options) => Configure(Options.DefaultName, options);

    private bool IsWithinLifetime(DateTime? notBefore, DateTime? expires, TimeSpan skew)
    {
        var now = time.GetUtcNow().UtcDateTime;
        return expires is { } end && end.ToUniversalTime() + skew > now && (notBefore is not { } start || start.ToUniversalTime() - skew <= now);
    }
}
