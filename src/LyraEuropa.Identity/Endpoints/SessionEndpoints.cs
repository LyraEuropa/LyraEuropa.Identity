using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>Features, registration, sign-in, refresh and logout.</summary>
internal static class SessionEndpoints
{
    public static void Map(RouteGroupBuilder group)
    {
        group.MapGet(IdentityRoutes.Features, (IdentityFeatureState features) => TypedResults.Ok(features.ToContract())).AllowAnonymous();
        group.MapPost(IdentityRoutes.Register, RegisterAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.Register);
        group.MapPost(IdentityRoutes.Login, LoginAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.Login);
        group.MapPost(IdentityRoutes.LoginTwoFactor, LoginTwoFactorAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.LoginTwoFactor);
        group.MapPost(IdentityRoutes.Refresh, RefreshAsync).AllowAnonymous().WithSessionGuard();
        group.MapPost(IdentityRoutes.Logout, LogoutAsync).AllowAnonymous().WithSessionGuard();
    }

    private static async Task<IResult> RegisterAsync(RegisterRequest? request, AccountService accounts, CancellationToken cancellationToken) =>
        ProblemResults.From(await accounts.RegisterAsync(request, cancellationToken).ConfigureAwait(false),
            // No profile: the address must be confirmed, and the answer is the same whether it already had an account or not.
            profile => profile is null ? TypedResults.Accepted((string?)null) : TypedResults.Created((string?)null, profile));

    private static async Task<IResult> LoginAsync(LoginRequest? request, LoginService login, SessionCookie cookie, HttpContext context, CancellationToken cancellationToken) =>
        Answer(await login.PasswordStepAsync(request, cancellationToken).ConfigureAwait(false), cookie, context);

    private static async Task<IResult> LoginTwoFactorAsync(
        TwoFactorLoginRequest? request, LoginService login, SessionCookie cookie, HttpContext context, CancellationToken cancellationToken) =>
        Answer(await login.TwoFactorStepAsync(request, cancellationToken).ConfigureAwait(false), cookie, context);

    private static async Task<IResult> RefreshAsync(SessionService sessions, SessionCookie cookie, HttpContext context, CancellationToken cancellationToken)
    {
        var refreshToken = cookie.Read(context);
        if (string.IsNullOrEmpty(refreshToken))
        {
            // An anonymous visitor has no session to renew: not an error, and no cookie to clear.
            return TypedResults.NoContent();
        }

        var outcome = await sessions.RefreshAsync(refreshToken, cancellationToken).ConfigureAwait(false);
        if (outcome.Error is not null)
        {
            cookie.Clear(context);
            return ProblemResults.From(outcome.Error);
        }

        // No rotated session: a concurrent request with the same token issued the new one and its answer sets the cookie.
        var refresh = outcome.Value!;
        if (refresh.Rotated is not null)
        {
            cookie.Write(context, refresh.Rotated);
        }

        return TypedResults.Ok(new AccessTokenResponse(refresh.AccessToken, refresh.AccessTokenExpiresAt));
    }

    private static async Task<IResult> LogoutAsync(SessionService sessions, SessionCookie cookie, HttpContext context, CancellationToken cancellationToken)
    {
        await sessions.CloseAsync(cookie.Read(context), cancellationToken).ConfigureAwait(false);
        cookie.Clear(context);
        return TypedResults.NoContent();
    }

    private static IResult Answer(Outcome<LoginStep> outcome, SessionCookie cookie, HttpContext context) =>
        ProblemResults.From(outcome, step =>
        {
            if (step.Session is not null)
            {
                cookie.Write(context, step.Session);
            }

            return TypedResults.Ok(step.Result);
        });
}
