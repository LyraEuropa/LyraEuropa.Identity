using Microsoft.AspNetCore.Identity;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>
/// Stands for an older hashing scheme an application moves away from: its hashes start with <c>legacy:</c>. They are checked here and
/// reported as needing a rehash; new hashes use the default hasher.
/// </summary>
public sealed class LegacyPrefixHasher : IIdentityPasswordHasher
{
    public const string Prefix = "legacy:";
    private readonly IdentityPasswordHasher modern = new();

    public string HashPassword(string password) => modern.HashPassword(password);

    public PasswordVerificationResult VerifyHashedPassword(string hashedPassword, string providedPassword)
    {
        if (!hashedPassword.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return modern.VerifyHashedPassword(hashedPassword, providedPassword);
        }

        return string.Equals(hashedPassword, Prefix + providedPassword, StringComparison.Ordinal)
            ? PasswordVerificationResult.SuccessRehashNeeded
            : PasswordVerificationResult.Failed;
    }
}
