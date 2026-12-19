namespace LyraEuropa.Identity.Data;

/// <summary>What a single-use user token proves.</summary>
public enum IdentityTokenPurpose
{
    /// <summary>Sets a new password.</summary>
    PasswordReset = 1,

    /// <summary>Confirms the e-mail address.</summary>
    EmailConfirmation = 2,

    /// <summary>Completes a sign-in with an authenticator code.</summary>
    TwoFactorLogin = 3,
}
