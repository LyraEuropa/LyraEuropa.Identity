using System.Collections.Concurrent;
using Microsoft.AspNetCore.Identity;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>The default hasher, recording every hash it is asked to check, so a test can count the verifications of one request.</summary>
public sealed class CountingPasswordHasher : IIdentityPasswordHasher
{
    private readonly IdentityPasswordHasher inner = new();

    public ConcurrentQueue<string> VerifiedHashes { get; } = new();

    public string HashPassword(string password) => inner.HashPassword(password);

    public PasswordVerificationResult VerifyHashedPassword(string hashedPassword, string providedPassword)
    {
        VerifiedHashes.Enqueue(hashedPassword);
        return inner.VerifyHashedPassword(hashedPassword, providedPassword);
    }
}
