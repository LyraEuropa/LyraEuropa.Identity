using System.Collections.Concurrent;

namespace LyraEuropa.Identity.Demo;

/// <summary>
/// Demo only: keeps the e-mails the identity package asks to send, so the reset and confirmation links can be followed
/// without a mail server. A real application registers a sender that delivers the message.
/// </summary>
public sealed class DemoOutbox(ILogger<DemoOutbox> logger) : IIdentityEmailSender
{
    private readonly ConcurrentQueue<DemoMail> _mails = new();

    public IReadOnlyList<DemoMail> Mails => _mails.ToArray();

    public Task SendEmailConfirmationAsync(string email, string link, CancellationToken cancellationToken) => KeepAsync(email, "Confirm your address", link);

    public Task SendPasswordResetAsync(string email, string link, CancellationToken cancellationToken) => KeepAsync(email, "Reset your password", link);

    private Task KeepAsync(string email, string subject, string link)
    {
        _mails.Enqueue(new DemoMail(DateTimeOffset.UtcNow, email, subject, link));
        logger.LogInformation("Demo outbox: {Subject} for {Email}", subject, email);
        return Task.CompletedTask;
    }
}

/// <summary>One e-mail kept by <see cref="DemoOutbox"/>.</summary>
public sealed record DemoMail(DateTimeOffset At, string To, string Subject, string Link);
