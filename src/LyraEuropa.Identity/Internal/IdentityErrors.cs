using Microsoft.AspNetCore.Http;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Internal;

/// <summary>The errors the identity API answers.</summary>
internal static class IdentityErrors
{
    public static IdentityError InvalidCredentials { get; } =
        new(StatusCodes.Status401Unauthorized, IdentityErrorCodes.InvalidCredentials, "Wrong e-mail address or password.");

    // Same code as a failed sign-in, but 400: a signed-in user retyping a password must not look like an expired session.
    public static IdentityError WrongCurrentPassword { get; } =
        new(StatusCodes.Status400BadRequest, IdentityErrorCodes.InvalidCredentials, "Wrong password.");

    public static IdentityError LockedOut { get; } =
        new(StatusCodes.Status403Forbidden, IdentityErrorCodes.LockedOut, "Too many failed attempts: the account is locked for a while.");

    public static IdentityError AccountDisabled { get; } =
        new(StatusCodes.Status403Forbidden, IdentityErrorCodes.AccountDisabled, "The account is disabled.");

    public static IdentityError EmailNotConfirmed { get; } =
        new(StatusCodes.Status403Forbidden, IdentityErrorCodes.EmailNotConfirmed, "Confirm the e-mail address before signing in.");

    public static IdentityError InvalidTwoFactorCode { get; } =
        new(StatusCodes.Status400BadRequest, IdentityErrorCodes.InvalidTwoFactorCode, "Wrong or expired authenticator code.");

    public static IdentityError EmailTaken { get; } =
        new(StatusCodes.Status409Conflict, IdentityErrorCodes.EmailTaken, "An account already uses this address.");

    public static IdentityError InvalidToken { get; } =
        new(StatusCodes.Status400BadRequest, IdentityErrorCodes.InvalidToken, "The link is wrong, used or expired.");

    public static IdentityError SessionExpired { get; } =
        new(StatusCodes.Status401Unauthorized, IdentityErrorCodes.SessionExpired, "The session is missing, expired or revoked: sign in again.");

    public static IdentityError RegistrationClosed { get; } =
        new(StatusCodes.Status403Forbidden, IdentityErrorCodes.RegistrationClosed, "Account creation is closed.");

    public static IdentityError FeatureDisabled { get; } =
        new(StatusCodes.Status400BadRequest, IdentityErrorCodes.FeatureDisabled, "This feature is turned off.");

    public static IdentityError Forbidden { get; } =
        new(StatusCodes.Status403Forbidden, IdentityErrorCodes.Forbidden, "You may not do this.");

    public static IdentityError TooManyRequests { get; } =
        new(StatusCodes.Status429TooManyRequests, IdentityErrorCodes.TooManyRequests, "Too many requests: wait before trying again.");

    // Other organizations of the same name kept taking the slug this one chose: the creation can be sent again.
    public static IdentityError SlugContention { get; } =
        new(StatusCodes.Status429TooManyRequests, IdentityErrorCodes.TooManyRequests, "Organizations with this name are being created at the same moment: try again.");

    public static IdentityError LastOwner { get; } =
        new(StatusCodes.Status409Conflict, IdentityErrorCodes.LastOwner, "The organization must keep at least one owner.");

    public static IdentityError ImpersonationRestricted { get; } =
        new(StatusCodes.Status403Forbidden, IdentityErrorCodes.ImpersonationRestricted, "This action is not allowed while viewing the application as another user.");

    public static IdentityError WeakPassword(string title) => new(StatusCodes.Status400BadRequest, IdentityErrorCodes.WeakPassword, title);

    public static IdentityError Validation(string title) => new(StatusCodes.Status400BadRequest, IdentityErrorCodes.ValidationFailed, title);

    public static IdentityError NotFound(string title) => new(StatusCodes.Status404NotFound, IdentityErrorCodes.NotFound, title);
}
