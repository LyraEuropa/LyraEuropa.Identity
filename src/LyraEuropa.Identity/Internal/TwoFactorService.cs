using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Authenticator setup, codes and recovery codes. The secret and the recovery code key are stored encrypted with Data Protection; a value
/// the key ring can no longer decrypt is logged (never its content) and its codes are refused instead of failing the request.
/// </summary>
internal sealed class TwoFactorService(
    IdentityDb db,
    IDataProtectionProvider protection,
    IIdentityPasswordHasher hasher,
    LockoutTracker lockout,
    IOptions<LyraIdentityOptions> options,
    TimeProvider time,
    ILogger<TwoFactorService> logger)
{
    private const int SecretBytes = 20;
    private readonly IDataProtector secretProtector = protection.CreateProtector("OmniEurope.Identity.TwoFactorSecret.v1");
    private readonly IDataProtector recoveryKeyProtector = protection.CreateProtector("OmniEurope.Identity.RecoveryCodeKey.v1");

    /// <summary>
    /// Loads the user for a step that only exists while the feature is on: the feature-disabled error comes first, whoever the user is,
    /// then the validation error when the user is in a state the step refuses.
    /// </summary>
    private async Task<Outcome<LyraUser>> LoadWhenEnabledAsync(
        Guid userId,
        Func<LyraUser, bool> refused,
        string refusal,
        CancellationToken cancellationToken)
    {
        if (!options.Value.TwoFactor.Enabled)
        {
            return IdentityErrors.FeatureDisabled;
        }

        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        return refused(user) ? IdentityErrors.Validation(refusal) : user;
    }

    public async Task<Outcome<TwoFactorSetupResponse>> SetupAsync(Guid userId, CancellationToken cancellationToken)
    {
        var loaded = await LoadWhenEnabledAsync(
            userId,
            current => current.TwoFactorEnabled,
            "The authenticator is already on; turn it off first.",
            cancellationToken).ConfigureAwait(false);
        if (loaded.Error is not null)
        {
            return loaded.Error;
        }

        var user = loaded.Value!;

        var secret = Base32.Encode(RandomNumberGenerator.GetBytes(SecretBytes));
        user.TwoFactorSecret = secretProtector.Protect(secret);
        user.LastTwoFactorStep = 0;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new TwoFactorSetupResponse(Group(secret), BuildUri(secret, user.Email));
    }

    /// <summary>Turns the authenticator on: the current password is checked first (failures count toward the lockout), then the code.</summary>
    public async Task<Outcome<RecoveryCodesResponse>> EnableAsync(Guid userId, TwoFactorEnableRequest? request, CancellationToken cancellationToken)
    {
        var loaded = await LoadWhenEnabledAsync(
            userId,
            current => current.TwoFactorEnabled || current.TwoFactorSecret is null,
            "Set the authenticator up first.",
            cancellationToken).ConfigureAwait(false);
        if (loaded.Error is not null)
        {
            return loaded.Error;
        }

        var user = loaded.Value!;

        var wrongPassword = await CheckPasswordAsync(user, request?.CurrentPassword, cancellationToken).ConfigureAwait(false);
        if (wrongPassword is not null)
        {
            return wrongPassword;
        }

        if (!await VerifyTotpAsync(user, request!.Code, cancellationToken).ConfigureAwait(false))
        {
            return IdentityErrors.InvalidTwoFactorCode;
        }

        user.TwoFactorEnabled = true;
        var codes = await ReplaceRecoveryCodesAsync(user, cancellationToken).ConfigureAwait(false);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return new RecoveryCodesResponse(codes);
    }

    public async Task<IdentityError?> DisableAsync(Guid userId, TwoFactorDisableRequest? request, CancellationToken cancellationToken)
    {
        var user = await db.Users.FirstAsync(candidate => candidate.Id == userId, cancellationToken).ConfigureAwait(false);
        var wrongPassword = await CheckPasswordAsync(user, request?.Password, cancellationToken).ConfigureAwait(false);
        if (wrongPassword is not null)
        {
            return wrongPassword;
        }

        await TurnOffAsync(user, cancellationToken).ConfigureAwait(false);
        return null;
    }

    /// <summary>Turns the authenticator off without any check: removes the secret, the recovery codes and their key, and saves.</summary>
    public async Task TurnOffAsync(LyraUser user, CancellationToken cancellationToken)
    {
        user.TwoFactorEnabled = false;
        user.TwoFactorSecret = null;
        user.RecoveryCodeKey = null;
        user.LastTwoFactorStep = 0;
        await db.RecoveryCodes.Where(code => code.UserId == user.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Checks a sign-in code: six digits are an authenticator code, anything else a recovery code.</summary>
    public Task<bool> VerifyLoginCodeAsync(LyraUser user, string? code, CancellationToken cancellationToken)
    {
        var trimmed = code?.Trim() ?? string.Empty;
        return trimmed.Length == TotpAlgorithm.Digits && trimmed.All(char.IsAsciiDigit)
            ? VerifyTotpAsync(user, trimmed, cancellationToken)
            : ConsumeRecoveryCodeAsync(user, trimmed, cancellationToken);
    }

    private Task<IdentityError?> CheckPasswordAsync(LyraUser user, string? password, CancellationToken cancellationToken) =>
        PasswordChecks.VerifyAsync(hasher, lockout, user, password, cancellationToken);

    private async Task<bool> VerifyTotpAsync(LyraUser user, string? code, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(code) || Unprotect(secretProtector, user.TwoFactorSecret, user.Id, "authenticator secret") is not { } secretText)
        {
            return false;
        }

        var secret = Base32.Decode(secretText);
        var step = TotpAlgorithm.MatchStep(secret, code.Trim(), TotpAlgorithm.StepAt(time.GetUtcNow()));
        if (step is null || step <= user.LastTwoFactorStep)
        {
            return false;
        }

        // Records the step only if no other request used it or a later one: a code works once.
        var accepted = await db.Users.Where(candidate => candidate.Id == user.Id && candidate.LastTwoFactorStep < step)
            .ExecuteUpdateAsync(setters => setters.SetProperty(candidate => candidate.LastTwoFactorStep, step.Value), cancellationToken)
            .ConfigureAwait(false);
        return accepted == 1;
    }

    private async Task<bool> ConsumeRecoveryCodeAsync(LyraUser user, string code, CancellationToken cancellationToken)
    {
        if (code.Length == 0 || Unprotect(recoveryKeyProtector, user.RecoveryCodeKey, user.Id, "recovery code key") is not { } keyText)
        {
            return false;
        }

        var hash = RecoveryCodes.Hash(Convert.FromBase64String(keyText), user.Id, code);
        DateTime? now = time.GetUtcNow().UtcDateTime;
        var consumed = await db.RecoveryCodes.Where(candidate => candidate.UserId == user.Id && candidate.CodeHash == hash && candidate.UsedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(candidate => candidate.UsedAt, now), cancellationToken)
            .ConfigureAwait(false);
        return consumed == 1;
    }

    // A value protected with a key the ring no longer holds (lost or replaced key ring, damaged value) throws: the code is then refused.
    private string? Unprotect(IDataProtector protector, string? protectedValue, Guid userId, string what)
    {
        if (protectedValue is null)
        {
            return null;
        }

        try
        {
            return protector.Unprotect(protectedValue);
        }
        catch (CryptographicException exception)
        {
            logger.LogError(
                exception,
                "The {What} of user {UserId} cannot be decrypted (Data Protection key ring changed or value damaged); the code is refused.",
                what,
                userId);
            return null;
        }
    }

    private async Task<IReadOnlyList<string>> ReplaceRecoveryCodesAsync(LyraUser user, CancellationToken cancellationToken)
    {
        await db.RecoveryCodes.Where(code => code.UserId == user.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        var key = RecoveryCodes.CreateKey();
        user.RecoveryCodeKey = recoveryKeyProtector.Protect(Convert.ToBase64String(key));
        var codes = Enumerable.Range(0, RecoveryCodes.Count).Select(_ => RecoveryCodes.Create()).ToList();
        db.RecoveryCodes.AddRange(codes.Select(code => new LyraRecoveryCode { Id = Guid.NewGuid(), UserId = user.Id, CodeHash = RecoveryCodes.Hash(key, user.Id, code) }));
        return codes;
    }

    private string BuildUri(string secret, string email)
    {
        var issuer = Uri.EscapeDataString(options.Value.TwoFactor.Issuer);
        var account = Uri.EscapeDataString(email);
        return $"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={TotpAlgorithm.Digits}&period={TotpAlgorithm.StepSeconds}";
    }

    private static string Group(string secret) =>
        string.Join(' ', Enumerable.Range(0, (secret.Length + 3) / 4).Select(index => secret.Substring(index * 4, Math.Min(4, secret.Length - (index * 4)))));
}
