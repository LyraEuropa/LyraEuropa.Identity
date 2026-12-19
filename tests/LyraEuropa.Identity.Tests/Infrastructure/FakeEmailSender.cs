using System.Collections.Concurrent;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Captures the e-mails instead of sending them.</summary>
public sealed class FakeEmailSender : IIdentityEmailSender
{
    public ConcurrentQueue<SentEmail> Sent { get; } = new();

    public Task SendEmailConfirmationAsync(string email, string confirmationLink, CancellationToken cancellationToken)
    {
        Sent.Enqueue(new SentEmail("confirm", email, confirmationLink));
        return Task.CompletedTask;
    }

    public Task SendPasswordResetAsync(string email, string resetLink, CancellationToken cancellationToken)
    {
        Sent.Enqueue(new SentEmail("reset", email, resetLink));
        return Task.CompletedTask;
    }

    public SentEmail Last(string kind, string email) => Sent.Last(sent => sent.Kind == kind && sent.Email == email);
}
