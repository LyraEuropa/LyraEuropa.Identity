using System.Collections.Concurrent;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Password step, second step and lockout. Unknown addresses cost the same hashing as known ones.</summary>
internal sealed class LoginService(
    IdentityDb db,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    SessionService sessions,
    TwoFactorService twoFactor,
    UserTokenService tokens,
    BootstrapAdministrators bootstrap,
    IdentityFeatureState features,
    IOptions<LyraIdentityOptions> options,
    TimeProvider time)
{
    // Hash of a random password made by the configured hasher (one per hasher type), checked when the account is unknown or locked so
    // the answer takes as long as for a known one and goes through the same code path.
    private static readonly ConcurrentDictionary<Type, string> DummyHashes = new();

    private string DummyHash() => DummyHashes.GetOrAdd(hasher.GetType(), _ => hasher.HashPassword(SecureTokens.Create()));

    public async Task<Outcome<LoginStep>> PasswordStepAsync(LoginRequest? request, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request?.Email) || request.Email.Length > InputRules.MaximumEmailLength || string.IsNullOrEmpty(request.Password)
            || request.Password.Length > IdentityPasswordOptions.MaximumLength)
        {
            return IdentityErrors.InvalidCredentials;
        }

        var normalized = InputRules.NormalizeEmail(request.Email);
        var user = await db.Users.FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
        if (user?.PasswordHash is null)
        {
            hasher.VerifyHashedPassword(DummyHash(), request.Password);
            return IdentityErrors.InvalidCredentials;
        }

        if (lockout.IsLocked(user))
        {
            hasher.VerifyHashedPassword(DummyHash(), request.Password);
            return IdentityErrors.LockedOut;
        }

        var check = hasher.VerifyHashedPassword(user.PasswordHash, request.Password);
        if (check == PasswordVerificationResult.Failed)
        {
            return await lockout.RecordFailureAsync(user.Id, cancellationToken).ConfigureAwait(false) ? IdentityErrors.InvalidCredentials : IdentityErrors.LockedOut;
        }

        if (check == PasswordVerificationResult.SuccessRehashNeeded)
        {
            user.PasswordHash = hasher.HashPassword(request.Password);
        }

        return await AfterPasswordAsync(user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<LoginStep>> TwoFactorStepAsync(TwoFactorLoginRequest? request, CancellationToken cancellationToken)
    {
        var token = await tokens.FindValidAsync(request?.TwoFactorToken, IdentityTokenPurpose.TwoFactorLogin, cancellationToken).ConfigureAwait(false);
        if (token is null)
        {
            return IdentityErrors.InvalidToken;
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == token.UserId, cancellationToken).ConfigureAwait(false);
        if (user.IsDisabled)
        {
            return IdentityErrors.AccountDisabled;
        }

        if (lockout.IsLocked(user))
        {
            return IdentityErrors.LockedOut;
        }

        if (!await twoFactor.VerifyLoginCodeAsync(user, request!.Code, cancellationToken).ConfigureAwait(false))
        {
            return await lockout.RecordFailureAsync(user.Id, cancellationToken).ConfigureAwait(false) ? IdentityErrors.InvalidTwoFactorCode : IdentityErrors.LockedOut;
        }

        return await tokens.TryConsumeAsync(token.Id, cancellationToken).ConfigureAwait(false)
            ? await CompleteAsync(user, cancellationToken).ConfigureAwait(false)
            : IdentityErrors.InvalidToken;
    }

    private async Task<Outcome<LoginStep>> AfterPasswordAsync(LyraUser user, CancellationToken cancellationToken)
    {
        if (user.IsDisabled)
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return IdentityErrors.AccountDisabled;
        }

        if (features.EmailConfirmationRequired && !user.EmailConfirmed)
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return IdentityErrors.EmailNotConfirmed;
        }

        if (!user.TwoFactorEnabled)
        {
            return await CompleteAsync(user, cancellationToken).ConfigureAwait(false);
        }

        var secondStep = tokens.Issue(user.Id, IdentityTokenPurpose.TwoFactorLogin, options.Value.TwoFactor.LoginTokenLifetime);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new LoginStep(new LoginResult(null, null, true, secondStep), null);
    }

    private async Task<Outcome<LoginStep>> CompleteAsync(LyraUser user, CancellationToken cancellationToken)
    {
        // Decided on the row: a lock written by a parallel failure after this user was loaded still refuses the right password.
        if (!await lockout.TryResetAsync(user.Id, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.LockedOut;
        }

        user.LastLoginAt = time.GetUtcNow().UtcDateTime;
        bootstrap.Apply(user);
        var session = await sessions.OpenAsync(user, cancellationToken).ConfigureAwait(false);
        return new LoginStep(new LoginResult(session.AccessToken, session.AccessTokenExpiresAt, false, null), session);
    }
}
