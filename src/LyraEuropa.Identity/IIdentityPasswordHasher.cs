using Microsoft.AspNetCore.Identity;

namespace LyraEuropa.Identity;

/// <summary>
/// Hashes and checks passwords. The default is <see cref="IdentityPasswordHasher"/> (PBKDF2). An application moving from another
/// scheme registers its own implementation that checks the old hashes and answers <see cref="PasswordVerificationResult.SuccessRehashNeeded"/>:
/// the password is then hashed again with <see cref="HashPassword"/> at the next successful sign-in.
/// </summary>
public interface IIdentityPasswordHasher
{
    /// <summary>Hashes a password for storage.</summary>
    /// <param name="password">Clear password.</param>
    /// <returns>The hash to store.</returns>
    string HashPassword(string password);

    /// <summary>Checks a password against a stored hash.</summary>
    /// <param name="hashedPassword">Stored hash.</param>
    /// <param name="providedPassword">Password typed by the user.</param>
    /// <returns>Failed, Success, or SuccessRehashNeeded when the hash should be replaced.</returns>
    PasswordVerificationResult VerifyHashedPassword(string hashedPassword, string providedPassword);
}
