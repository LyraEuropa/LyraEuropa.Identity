using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>Profile, password, e-mail links and authenticator of the user.</summary>
internal static class AccountEndpoints
{
    public static void Map(RouteGroupBuilder group)
    {
        var signedIn = group.MapGroup(string.Empty).RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);
        signedIn.MapGet(IdentityRoutes.Me, GetProfileAsync);

        // The account itself is never changed by someone viewing it as its owner: profile, password and authenticator stay the owner's.
        var ownerOnly = signedIn.MapGroup(string.Empty).WithoutImpersonation();
        ownerOnly.MapPut(IdentityRoutes.Me, UpdateProfileAsync);
        ownerOnly.MapPost(IdentityRoutes.ChangePassword, ChangePasswordAsync);
        ownerOnly.MapPost(IdentityRoutes.TwoFactorSetup, SetupTwoFactorAsync);
        ownerOnly.MapPost(IdentityRoutes.TwoFactorEnable, EnableTwoFactorAsync);
        ownerOnly.MapPost(IdentityRoutes.TwoFactorDisable, DisableTwoFactorAsync);

        group.MapPost(IdentityRoutes.ForgotPassword, ForgotPasswordAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.ForgotPassword);
        group.MapPost(IdentityRoutes.ResetPassword, ResetPasswordAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.ResetPassword);
        group.MapPost(IdentityRoutes.ConfirmEmail, ConfirmEmailAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.ConfirmEmail);
        group.MapPost(IdentityRoutes.ResendConfirmation, ResendConfirmationAsync).AllowAnonymous().WithIdentityRateLimit(IdentityRoutes.ResendConfirmation);
    }

    private static async Task<IResult> GetProfileAsync(ClaimsPrincipal user, AccountService accounts, CancellationToken cancellationToken) =>
        TypedResults.Ok(await accounts.GetProfileAsync(CurrentUser.Id(user), cancellationToken).ConfigureAwait(false));

    private static async Task<IResult> UpdateProfileAsync(ClaimsPrincipal user, UpdateProfileRequest? request, AccountService accounts, CancellationToken cancellationToken) =>
        ProblemResults.From(await accounts.UpdateProfileAsync(CurrentUser.Id(user), request, cancellationToken).ConfigureAwait(false), TypedResults.Ok);

    private static async Task<IResult> ChangePasswordAsync(ClaimsPrincipal user, ChangePasswordRequest? request, AccountService accounts, CancellationToken cancellationToken) =>
        ProblemResults.From(
            await accounts.ChangePasswordAsync(CurrentUser.Id(user), user.GetIdentitySessionId(), request, cancellationToken).ConfigureAwait(false),
            TypedResults.NoContent);

    private static async Task<IResult> SetupTwoFactorAsync(ClaimsPrincipal user, TwoFactorService twoFactor, CancellationToken cancellationToken) =>
        ProblemResults.From(await twoFactor.SetupAsync(CurrentUser.Id(user), cancellationToken).ConfigureAwait(false), TypedResults.Ok);

    private static async Task<IResult> EnableTwoFactorAsync(ClaimsPrincipal user, TwoFactorEnableRequest? request, TwoFactorService twoFactor, CancellationToken cancellationToken) =>
        ProblemResults.From(await twoFactor.EnableAsync(CurrentUser.Id(user), request, cancellationToken).ConfigureAwait(false), TypedResults.Ok);

    private static async Task<IResult> DisableTwoFactorAsync(ClaimsPrincipal user, TwoFactorDisableRequest? request, TwoFactorService twoFactor, CancellationToken cancellationToken) =>
        ProblemResults.From(await twoFactor.DisableAsync(CurrentUser.Id(user), request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent);

    private static async Task<IResult> ForgotPasswordAsync(ForgotPasswordRequest? request, EmailFlowService emails, CancellationToken cancellationToken)
    {
        await emails.ForgotPasswordAsync(request, cancellationToken).ConfigureAwait(false);
        return TypedResults.Accepted((string?)null);
    }

    private static async Task<IResult> ResetPasswordAsync(ResetPasswordRequest? request, EmailFlowService emails, CancellationToken cancellationToken) =>
        ProblemResults.From(await emails.ResetPasswordAsync(request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent);

    private static async Task<IResult> ConfirmEmailAsync(ConfirmEmailRequest? request, EmailFlowService emails, CancellationToken cancellationToken) =>
        ProblemResults.From(await emails.ConfirmEmailAsync(request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent);

    private static async Task<IResult> ResendConfirmationAsync(ResendConfirmationRequest? request, EmailFlowService emails, CancellationToken cancellationToken)
    {
        await emails.ResendConfirmationAsync(request, cancellationToken).ConfigureAwait(false);
        return TypedResults.Accepted((string?)null);
    }
}
