namespace LyraEuropa.Identity.Contracts;

/// <summary>Values of the <c>code</c> extension of the problem details the identity API answers.</summary>
public static class IdentityErrorCodes
{
    /// <summary>Wrong e-mail address or password; the answer never says which.</summary>
    public const string InvalidCredentials = "invalid_credentials";

    /// <summary>Too many failed attempts: the account is locked for a while.</summary>
    public const string LockedOut = "locked_out";

    /// <summary>The account is disabled by an administrator.</summary>
    public const string AccountDisabled = "account_disabled";

    /// <summary>The address must be confirmed before signing in.</summary>
    public const string EmailNotConfirmed = "email_not_confirmed";

    /// <summary>Wrong or expired authenticator code.</summary>
    public const string InvalidTwoFactorCode = "invalid_two_factor_code";

    /// <summary>The password does not follow the password rules.</summary>
    public const string WeakPassword = "weak_password";

    /// <summary>An account already uses this address.</summary>
    public const string EmailTaken = "email_taken";

    /// <summary>The token of a link is wrong, used or expired.</summary>
    public const string InvalidToken = "invalid_token";

    /// <summary>The session is missing, expired or revoked: sign in again.</summary>
    public const string SessionExpired = "session_expired";

    /// <summary>Account creation is closed on this application.</summary>
    public const string RegistrationClosed = "registration_closed";

    /// <summary>A field is missing or malformed.</summary>
    public const string ValidationFailed = "validation_failed";

    /// <summary>The feature is turned off on this application.</summary>
    public const string FeatureDisabled = "feature_disabled";

    /// <summary>The signed-in user may not do this (missing permission, not a member of the organization, not an administrator).</summary>
    public const string Forbidden = "forbidden";

    /// <summary>The user, role or organization does not exist.</summary>
    public const string NotFound = "not_found";

    /// <summary>Too many requests from this address: wait before trying again.</summary>
    public const string TooManyRequests = "too_many_requests";

    /// <summary>The change would leave the organization without any owner.</summary>
    public const string LastOwner = "last_owner";

    /// <summary>The action is refused while viewing the application as another user (password, authenticator, profile, administration).</summary>
    public const string ImpersonationRestricted = "impersonation_restricted";
}
