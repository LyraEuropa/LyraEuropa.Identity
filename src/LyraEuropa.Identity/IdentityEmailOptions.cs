namespace LyraEuropa.Identity;

/// <summary>E-mail confirmation and reset links.</summary>
public sealed class IdentityEmailOptions
{
    /// <summary>Whether the address must be confirmed before signing in. Default: <see cref="EmailConfirmationMode.Automatic"/>.</summary>
    public EmailConfirmationMode ConfirmationMode { get; set; } = EmailConfirmationMode.Automatic;

    /// <summary>
    /// Absolute public address of the application (for example <c>https://app.example.com</c>), used to build the links of the e-mails.
    /// Required when an <see cref="IIdentityEmailSender"/> is registered; links are never built from the request host.
    /// </summary>
    public string? PublicBaseUrl { get; set; }

    /// <summary>Page path of the reset link; the token is appended. Default: <c>/account/reset-password?token=</c>.</summary>
    public string ResetPasswordPath { get; set; } = "/account/reset-password?token=";

    /// <summary>Page path of the confirmation link; the token is appended. Default: <c>/account/confirm-email?token=</c>.</summary>
    public string ConfirmEmailPath { get; set; } = "/account/confirm-email?token=";

    /// <summary>Lifetime of a reset link. Default: 1 hour.</summary>
    public TimeSpan ResetTokenLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Lifetime of a confirmation link. Default: 48 hours.</summary>
    public TimeSpan ConfirmationTokenLifetime { get; set; } = TimeSpan.FromHours(48);
}
