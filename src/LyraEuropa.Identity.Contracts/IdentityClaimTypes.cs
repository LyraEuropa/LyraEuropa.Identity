namespace LyraEuropa.Identity.Contracts;

/// <summary>Claims carried by an access token.</summary>
public static class IdentityClaimTypes
{
    /// <summary>User identifier.</summary>
    public const string UserId = "sub";

    /// <summary>E-mail address.</summary>
    public const string Email = "email";

    /// <summary>Display name.</summary>
    public const string Name = "name";

    /// <summary>Present with the value <c>true</c> for an administrator of the whole application.</summary>
    public const string Administrator = "oe_admin";

    /// <summary>Session identifier; revoking the session invalidates the refresh cookie.</summary>
    public const string SessionId = "sid";

    /// <summary>
    /// Actor claim (RFC 8693): present only while a user views the application as another one. A JSON object whose <c>sub</c>,
    /// <c>email</c> and <c>name</c> describe the real user, while <see cref="UserId"/>, <see cref="Email"/> and <see cref="Name"/> describe
    /// the user viewed as.
    /// </summary>
    public const string Actor = "act";

    /// <summary>Identifier of the running impersonation, present together with <see cref="Actor"/>.</summary>
    public const string Impersonation = "oe_imp";
}
