using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Signs access tokens (JWT, HMAC SHA-256). During an impersonation the token describes the target and carries the real user in the
/// RFC 8693 <c>act</c> claim and the impersonation identifier, so the application and the audit trail always know who really acts.
/// </summary>
internal sealed class AccessTokenIssuer(IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    private readonly JsonWebTokenHandler handler = new() { SetDefaultTimesOnTokenCreation = false };

    public static SymmetricSecurityKey CreateKey(IdentityJwtOptions jwt) => new(Encoding.UTF8.GetBytes(jwt.SigningKey ?? string.Empty));

    public (string Token, DateTimeOffset ExpiresAt) Issue(LyraUser user, Guid sessionId, ImpersonationGrant? impersonation = null)
    {
        var jwt = options.Value.Jwt;
        var now = time.GetUtcNow();
        var expiresAt = now + jwt.AccessTokenLifetime;
        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [IdentityClaimTypes.UserId] = user.Id.ToString(),
            [IdentityClaimTypes.Email] = user.Email,
            [IdentityClaimTypes.Name] = user.DisplayName,
            [IdentityClaimTypes.SessionId] = sessionId.ToString(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("N"),
        };
        if (user.IsAdministrator)
        {
            claims[IdentityClaimTypes.Administrator] = "true";
        }

        if (impersonation is not null)
        {
            claims[IdentityClaimTypes.Actor] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [IdentityClaimTypes.UserId] = impersonation.Actor.Id.ToString(),
                [IdentityClaimTypes.Email] = impersonation.Actor.Email,
                [IdentityClaimTypes.Name] = impersonation.Actor.DisplayName,
            };
            claims[IdentityClaimTypes.Impersonation] = impersonation.Id.ToString();
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            Claims = claims,
            SigningCredentials = new SigningCredentials(CreateKey(jwt), SecurityAlgorithms.HmacSha256),
        };
        return (handler.CreateToken(descriptor), expiresAt);
    }
}
