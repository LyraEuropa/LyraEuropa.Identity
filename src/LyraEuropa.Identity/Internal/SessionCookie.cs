using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Internal;

/// <summary>The refresh cookie: HttpOnly, Secure, SameSite=Strict, sent only to the session routes.</summary>
internal sealed class SessionCookie(IOptions<LyraIdentityOptions> options, IdentityEndpointState endpoints)
{
    private string Name => options.Value.Sessions.CookieName;

    public void Write(HttpContext context, IssuedSession session) =>
        context.Response.Cookies.Append(Name, session.RefreshToken, CreateOptions(context, session.RefreshTokenExpiresAt));

    public string? Read(HttpContext context) => context.Request.Cookies[Name];

    public void Clear(HttpContext context) => context.Response.Cookies.Delete(Name, CreateOptions(context, null));

    private CookieOptions CreateOptions(HttpContext context, DateTimeOffset? expires) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        IsEssential = true,
        Path = context.Request.PathBase.Add(endpoints.SessionPath).Value,
        Expires = expires,
    };
}
