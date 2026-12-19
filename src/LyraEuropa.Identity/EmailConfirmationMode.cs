namespace LyraEuropa.Identity;

/// <summary>Whether an account must confirm its e-mail address before signing in.</summary>
public enum EmailConfirmationMode
{
    /// <summary>Required when an <see cref="IIdentityEmailSender"/> is registered, otherwise not asked.</summary>
    Automatic = 0,

    /// <summary>Always required; the host refuses to start without an <see cref="IIdentityEmailSender"/>.</summary>
    Required = 1,

    /// <summary>A confirmation link is sent when a sender is registered, but signing in does not wait for it.</summary>
    Optional = 2,
}
