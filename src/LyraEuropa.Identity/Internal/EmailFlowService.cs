using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Reset and confirmation links. The anonymous requests never reveal whether an address has an account.</summary>
internal sealed class EmailFlowService(
    IdentityDb db,
    UserTokenService tokens,
    SessionService sessions,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    BootstrapAdministrators bootstrap,
    IServiceProvider services,
    IOptions<LyraIdentityOptions> options)
{
    private IdentityEmailOptions Email => options.Value.Email;

    private IIdentityEmailSender? Sender => services.GetService<IIdentityEmailSender>();

    public async Task ForgotPasswordAsync(ForgotPasswordRequest? request, CancellationToken cancellationToken)
    {
        var user = await FindByEmailAsync(request?.Email, cancellationToken).ConfigureAwait(false);
        if (user is not null && !user.IsDisabled)
        {
            await SendResetAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task ResendConfirmationAsync(ResendConfirmationRequest? request, CancellationToken cancellationToken)
    {
        var user = await FindByEmailAsync(request?.Email, cancellationToken).ConfigureAwait(false);
        if (user is not null && !user.IsDisabled && !user.EmailConfirmed)
        {
            await SendConfirmationAsync(user, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Sends a reset link; false when no e-mail sender is registered.</summary>
    public async Task<bool> SendResetAsync(LyraUser user, CancellationToken cancellationToken)
    {
        var sender = Sender;
        if (sender is null)
        {
            return false;
        }

        var token = tokens.Issue(user.Id, IdentityTokenPurpose.PasswordReset, Email.ResetTokenLifetime);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await sender.SendPasswordResetAsync(user.Email, BuildLink(Email.ResetPasswordPath, token), cancellationToken).ConfigureAwait(false);
        return true;
    }

    public async Task SendConfirmationAsync(LyraUser user, CancellationToken cancellationToken)
    {
        var sender = Sender;
        if (sender is null)
        {
            return;
        }

        var token = tokens.Issue(user.Id, IdentityTokenPurpose.EmailConfirmation, Email.ConfirmationTokenLifetime);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await sender.SendEmailConfirmationAsync(user.Email, BuildLink(Email.ConfirmEmailPath, token), cancellationToken).ConfigureAwait(false);
    }

    public async Task<IdentityError?> ResetPasswordAsync(ResetPasswordRequest? request, CancellationToken cancellationToken)
    {
        var weak = InputRules.CheckPassword(request?.NewPassword, options.Value.Passwords.MinimumLength);
        if (weak is not null)
        {
            return weak;
        }

        var userId = await tokens.ConsumeAsync(request!.Token, IdentityTokenPurpose.PasswordReset, cancellationToken).ConfigureAwait(false);
        var user = userId is null ? null : await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return IdentityErrors.InvalidToken;
        }

        user.PasswordHash = hasher.HashPassword(request.NewPassword);
        user.EmailConfirmed = true; // The link reached the inbox: the address is proved.
        LockoutTracker.Reset(user);
        bootstrap.Apply(user);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await tokens.ConsumeAllAsync(user.Id, IdentityTokenPurpose.PasswordReset, cancellationToken).ConfigureAwait(false);
        // A sign-in that passed the old password must not finish with the second step after the password changed.
        await tokens.ConsumeAllAsync(user.Id, IdentityTokenPurpose.TwoFactorLogin, cancellationToken).ConfigureAwait(false);
        await sessions.RevokeAllAsync(user.Id, null, cancellationToken).ConfigureAwait(false);
        return null;
    }

    /// <summary>
    /// Confirms the address with the link and the password of the account, checked under the lockout. The link alone is not enough:
    /// someone who registered another person's address with their own password would otherwise have the account confirmed (and
    /// promoted when the address is a bootstrap administrator) by the owner of the mailbox clicking it, and keep it with their
    /// password. A wrong password counts as a failed attempt and leaves the link usable.
    /// </summary>
    public async Task<IdentityError?> ConfirmEmailAsync(ConfirmEmailRequest? request, CancellationToken cancellationToken)
    {
        var token = await tokens.FindValidAsync(request?.Token, IdentityTokenPurpose.EmailConfirmation, cancellationToken).ConfigureAwait(false);
        var user = token is null ? null : await db.Users.FirstOrDefaultAsync(candidate => candidate.Id == token.UserId, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return IdentityErrors.InvalidToken;
        }

        var wrongPassword = await PasswordChecks.VerifyAsync(hasher, lockout, user, request!.Password, cancellationToken).ConfigureAwait(false);
        if (wrongPassword is not null)
        {
            return wrongPassword;
        }

        if (!await tokens.TryConsumeAsync(token!.Id, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.InvalidToken;
        }

        user.EmailConfirmed = true;
        bootstrap.Apply(user);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return null;
    }

    private async Task<LyraUser?> FindByEmailAsync(string? email, CancellationToken cancellationToken)
    {
        if (!InputRules.IsValidEmail(email))
        {
            return null;
        }

        var normalized = InputRules.NormalizeEmail(email!);
        return await db.Users.FirstOrDefaultAsync(candidate => candidate.NormalizedEmail == normalized, cancellationToken).ConfigureAwait(false);
    }

    // Built only from the configured public address, never from the request host, so a forged Host header cannot redirect the link.
    private string BuildLink(string path, string token) => Email.PublicBaseUrl!.TrimEnd('/') + path + Uri.EscapeDataString(token);
}
