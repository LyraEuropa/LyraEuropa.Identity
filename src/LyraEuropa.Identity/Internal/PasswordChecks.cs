using Microsoft.AspNetCore.Identity;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Re-checks the password of a signed-in user before a sensitive change.</summary>
internal static class PasswordChecks
{
    public static bool Matches(IIdentityPasswordHasher hasher, LyraUser user, string? password) =>
        user.PasswordHash is not null
        && !string.IsNullOrEmpty(password)
        && password.Length <= IdentityPasswordOptions.MaximumLength
        && hasher.VerifyHashedPassword(user.PasswordHash, password) != PasswordVerificationResult.Failed;

    /// <summary>
    /// Checks the password under the lockout: a wrong one counts as a failure, a right one resets the counter. Both outcomes are decided on
    /// the row, so a lock written by a parallel request after the user was loaded is honoured. Null when the password is accepted.
    /// </summary>
    public static async Task<IdentityError?> VerifyAsync(
        IIdentityPasswordHasher hasher, LockoutTracker lockout, LyraUser user, string? password, CancellationToken cancellationToken)
    {
        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!Matches(hasher, user, password))
        {
            return await lockout.RecordFailureAsync(user.Id, cancellationToken).ConfigureAwait(false)
                ? IdentityErrors.WrongCurrentPassword
                : IdentityErrors.LockedOut;
        }

        return await lockout.TryResetAsync(user.Id, cancellationToken).ConfigureAwait(false) ? null : IdentityErrors.LockedOut;
    }
}
