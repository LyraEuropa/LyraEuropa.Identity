using System.Net.Mail;

namespace LyraEuropa.Identity.Internal;

/// <summary>Checks and normalizes what users type.</summary>
internal static class InputRules
{
    public const int MaximumEmailLength = 256;
    public const int MaximumNameLength = 100;

    public static string NormalizeEmail(string email) => email.Trim().ToUpperInvariant();

    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return false;
        }

        var trimmed = email.Trim();
        return trimmed.Length <= MaximumEmailLength
            && MailAddress.TryCreate(trimmed, out var address)
            && string.Equals(address.Address, trimmed, StringComparison.Ordinal);
    }

    public static bool IsValidName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Trim().Length <= MaximumNameLength;

    public static IdentityError? CheckPassword(string? password, int minimumLength)
    {
        if (string.IsNullOrEmpty(password) || password.Length < minimumLength)
        {
            return IdentityErrors.WeakPassword($"The password needs at least {minimumLength} characters.");
        }

        return password.Length > IdentityPasswordOptions.MaximumLength
            ? IdentityErrors.WeakPassword($"The password has at most {IdentityPasswordOptions.MaximumLength} characters.")
            : null;
    }
}
