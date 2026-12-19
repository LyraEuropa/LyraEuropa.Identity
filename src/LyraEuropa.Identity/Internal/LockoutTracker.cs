using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Counts failed attempts in the database and locks the account after too many. Every decision is taken by a conditional update on the
/// row, never from the loaded entity, so parallel attempts cannot get more tries than the limit: each counted failure is one update that
/// matched an unlocked row, and the update that reaches the limit sets the lock end in the same statement.
/// </summary>
internal sealed class LockoutTracker(IdentityDb db, IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    /// <summary>Fast check on the loaded entity, to skip the work for an account already known locked. Never the final decision.</summary>
    public bool IsLocked(LyraUser user) => user.LockoutEndsAt is { } end && end > time.GetUtcNow().UtcDateTime;

    /// <summary>Counts a failed attempt; false when the account is locked, so the attempt was not counted and must be answered as locked.</summary>
    public async Task<bool> RecordFailureAsync(Guid userId, CancellationToken cancellationToken)
    {
        var lockout = options.Value.Lockout;
        var now = time.GetUtcNow().UtcDateTime;
        DateTime? lockedUntil = now + lockout.Duration;
        await ClearExpiredAsync(userId, now, cancellationToken).ConfigureAwait(false);

        // The lock end is assigned before the counter and only reads the counter, so the statement means the same on every provider,
        // including those that apply the assignments of an UPDATE from left to right.
        var counted = await Unlocked(userId, now).ExecuteUpdateAsync(
            setters => setters
                .SetProperty(candidate => candidate.LockoutEndsAt, candidate => candidate.FailedLoginCount + 1 >= lockout.MaxFailedAttempts ? lockedUntil : null)
                .SetProperty(candidate => candidate.FailedLoginCount, candidate => candidate.FailedLoginCount + 1),
            cancellationToken).ConfigureAwait(false);
        return counted == 1;
    }

    /// <summary>Resets the counter after a success; false when the account is locked, so the success must be refused.</summary>
    public async Task<bool> TryResetAsync(Guid userId, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var reset = await Unlocked(userId, now).ExecuteUpdateAsync(
            setters => setters.SetProperty(candidate => candidate.LockoutEndsAt, (DateTime?)null).SetProperty(candidate => candidate.FailedLoginCount, 0),
            cancellationToken).ConfigureAwait(false);
        return reset == 1;
    }

    /// <summary>Clears the counter and any lock on the loaded entity, for a flow that proved the owner another way (a reset link).</summary>
    public static void Reset(LyraUser user)
    {
        user.FailedLoginCount = 0;
        user.LockoutEndsAt = null;
    }

    private IQueryable<LyraUser> Unlocked(Guid userId, DateTime now) =>
        db.Users.Where(candidate => candidate.Id == userId && (candidate.LockoutEndsAt == null || candidate.LockoutEndsAt <= now));

    // A lockout that is over starts the counting again. Only one request can match: the first one clears the end it filters on.
    private Task<int> ClearExpiredAsync(Guid userId, DateTime now, CancellationToken cancellationToken) =>
        db.Users.Where(candidate => candidate.Id == userId && candidate.LockoutEndsAt != null && candidate.LockoutEndsAt <= now)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(candidate => candidate.LockoutEndsAt, (DateTime?)null).SetProperty(candidate => candidate.FailedLoginCount, 0),
                cancellationToken);
}
