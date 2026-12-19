using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Registration, profile and password change of the signed-in user.</summary>
internal sealed class AccountService(
    IdentityDb db,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    SessionService sessions,
    EmailFlowService emails,
    UserTokenService tokens,
    BootstrapAdministrators bootstrap,
    UserProfiles profiles,
    IdentityFeatureState features,
    IOptions<LyraIdentityOptions> options,
    TimeProvider time)
{
    /// <summary>
    /// Creates an account. When the address must be confirmed, the outcome never tells whether the address already has an account: the
    /// value is null both for a new address (the account is created and the confirmation link sent) and for a known one (nothing is
    /// created; an enabled account receives a password reset link, which proves the mailbox, a disabled one nothing). Otherwise the
    /// profile of the new account, or <see cref="IdentityErrors.EmailTaken"/>.
    /// </summary>
    public async Task<Outcome<UserProfile?>> RegisterAsync(RegisterRequest? request, CancellationToken cancellationToken)
    {
        var invalid = Validate(request);
        if (invalid is not null)
        {
            return invalid;
        }

        // Hashed before the lookup, so a known address costs the same hashing as a new one.
        var passwordHash = hasher.HashPassword(request!.Password);
        var normalized = InputRules.NormalizeEmail(request.Email);
        var existing = await db.Users.FirstOrDefaultAsync(user => user.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
        if (existing is not null)
        {
            return await AnswerKnownAddressAsync(existing, cancellationToken).ConfigureAwait(false);
        }

        var created = new LyraUser
        {
            Id = Guid.NewGuid(),
            Email = request.Email.Trim(),
            NormalizedEmail = normalized,
            DisplayName = request.DisplayName.Trim(),
            PasswordHash = passwordHash,
            CreatedAt = time.GetUtcNow().UtcDateTime,
        };
        bootstrap.Apply(created);
        var winner = await TryInsertAsync(created, cancellationToken).ConfigureAwait(false);
        if (winner is not null)
        {
            return await AnswerKnownAddressAsync(winner, cancellationToken).ConfigureAwait(false);
        }

        await emails.SendConfirmationAsync(created, cancellationToken).ConfigureAwait(false);
        return features.EmailConfirmationRequired ? null : await profiles.ToProfileAsync(created, cancellationToken).ConfigureAwait(false);
    }

    public async Task<UserProfile> GetProfileAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await db.Users.AsNoTracking().FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        return await profiles.ToProfileAsync(user, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Outcome<UserProfile>> UpdateProfileAsync(Guid userId, UpdateProfileRequest? request, CancellationToken cancellationToken)
    {
        if (!InputRules.IsValidName(request?.DisplayName))
        {
            return IdentityErrors.Validation($"The display name is required and has at most {InputRules.MaximumNameLength} characters.");
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        user.DisplayName = request!.DisplayName.Trim();
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return await profiles.ToProfileAsync(user, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Changes the password, closes every other session of the user, ends the sign-ins waiting for their second step and the password
    /// reset links sent before.
    /// </summary>
    public async Task<IdentityError?> ChangePasswordAsync(Guid userId, Guid? currentSessionId, ChangePasswordRequest? request, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        var wrongPassword = await PasswordChecks.VerifyAsync(hasher, lockout, user, request?.CurrentPassword, cancellationToken).ConfigureAwait(false);
        if (wrongPassword is not null)
        {
            return wrongPassword;
        }

        var weak = InputRules.CheckPassword(request!.NewPassword, options.Value.Passwords.MinimumLength);
        if (weak is not null)
        {
            return weak;
        }

        user.PasswordHash = hasher.HashPassword(request.NewPassword);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await sessions.RevokeAllAsync(user.Id, currentSessionId, cancellationToken).ConfigureAwait(false);
        // A sign-in that passed the old password must not finish with the second step after the password changed.
        await tokens.ConsumeAllAsync(user.Id, IdentityTokenPurpose.TwoFactorLogin, cancellationToken).ConfigureAwait(false);
        // A reset link sent before (to someone who asked for it, or read the mailbox) must not set the password over the new one.
        await tokens.ConsumeAllAsync(user.Id, IdentityTokenPurpose.PasswordReset, cancellationToken).ConfigureAwait(false);
        return null;
    }

    private IdentityError? Validate(RegisterRequest? request)
    {
        if (!options.Value.RegistrationOpen)
        {
            return IdentityErrors.RegistrationClosed;
        }

        if (!InputRules.IsValidEmail(request?.Email))
        {
            return IdentityErrors.Validation("A valid e-mail address is required.");
        }

        return InputRules.IsValidName(request!.DisplayName)
            ? InputRules.CheckPassword(request.Password, options.Value.Passwords.MinimumLength)
            : IdentityErrors.Validation($"The display name is required and has at most {InputRules.MaximumNameLength} characters.");
    }

    // A known address: email_taken when confirmation is not required; otherwise the same answer as a new address, and the owner of an
    // enabled account gets a reset link (the owner who forgot the account takes it back, and an account someone else opened with this
    // address is taken back by the owner of the mailbox).
    private async Task<Outcome<UserProfile?>> AnswerKnownAddressAsync(LyraUser existing, CancellationToken cancellationToken)
    {
        if (!features.EmailConfirmationRequired)
        {
            return IdentityErrors.EmailTaken;
        }

        if (!existing.IsDisabled)
        {
            await emails.SendResetAsync(existing, cancellationToken).ConfigureAwait(false);
        }

        return (UserProfile?)null;
    }

    // Two registrations of the same address can race past the first check; the unique index decides and the loser is answered as for a
    // known address. Returns the account that won, null when this one was inserted.
    private async Task<LyraUser?> TryInsertAsync(LyraUser user, CancellationToken cancellationToken)
    {
        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch (DbUpdateException)
        {
            db.Detach(user);
            var winner = await db.Users.FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == user.NormalizedEmail, cancellationToken).ConfigureAwait(false);
            if (winner is null)
            {
                throw;
            }

            return winner;
        }
    }
}
