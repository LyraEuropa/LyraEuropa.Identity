namespace LyraEuropa.Identity;

/// <summary>
/// Sends the e-mails of the identity flows. The application implements it with its own mail service and registers it;
/// without it, e-mail confirmation and password reset are unavailable.
/// </summary>
public interface IIdentityEmailSender
{
    /// <summary>Sends the link that confirms an e-mail address.</summary>
    /// <param name="email">Recipient address.</param>
    /// <param name="confirmationLink">Absolute link to the confirmation page, token included.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task completed once the e-mail is handed over.</returns>
    Task SendEmailConfirmationAsync(string email, string confirmationLink, CancellationToken cancellationToken);

    /// <summary>Sends the link that sets a new password.</summary>
    /// <param name="email">Recipient address.</param>
    /// <param name="resetLink">Absolute link to the reset page, token included.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task completed once the e-mail is handed over.</returns>
    Task SendPasswordResetAsync(string email, string resetLink, CancellationToken cancellationToken);
}
