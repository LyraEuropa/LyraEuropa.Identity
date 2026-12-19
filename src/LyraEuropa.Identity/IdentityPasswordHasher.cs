using Microsoft.AspNetCore.Identity;

namespace LyraEuropa.Identity;

/// <summary>Default password hasher: the PBKDF2 format of ASP.NET Core, which reports hashes made with weaker settings as needing a rehash.</summary>
public sealed class IdentityPasswordHasher : IIdentityPasswordHasher
{
    // The ASP.NET Core format never reads the user argument, so the hasher needs no account type.
    private static readonly object HashingUser = new();
    private readonly PasswordHasher<object> inner = new();

    /// <inheritdoc />
    public string HashPassword(string password) => inner.HashPassword(HashingUser, password);

    /// <inheritdoc />
    public PasswordVerificationResult VerifyHashedPassword(string hashedPassword, string providedPassword)
    {
        ArgumentNullException.ThrowIfNull(hashedPassword);
        ArgumentNullException.ThrowIfNull(providedPassword);
        return inner.VerifyHashedPassword(HashingUser, hashedPassword, providedPassword);
    }
}
