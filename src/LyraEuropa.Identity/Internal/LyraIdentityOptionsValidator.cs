using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Internal;

/// <summary>Refuses to start with a configuration that would be unsafe or could not work.</summary>
internal sealed class LyraIdentityOptionsValidator(IServiceProviderIsService services) : IValidateOptions<LyraIdentityOptions>
{
    public ValidateOptionsResult Validate(string? name, LyraIdentityOptions options)
    {
        var failures = new List<string>();
        CheckJwt(options.Jwt, failures);
        CheckDurations(options, failures);
        var senderRegistered = services.IsService(typeof(IIdentityEmailSender));
        CheckEmail(options.Email, senderRegistered, failures);
        CheckBootstrap(options, senderRegistered, failures);
        if (options.Passwords.MinimumLength < 1 || options.Passwords.MinimumLength > IdentityPasswordOptions.MaximumLength)
        {
            failures.Add($"Passwords.MinimumLength must be between 1 and {IdentityPasswordOptions.MaximumLength}.");
        }

        if (options.Lockout.MaxFailedAttempts < 1 || options.RateLimiting.PermitLimit < 1)
        {
            failures.Add("Lockout.MaxFailedAttempts and RateLimiting.PermitLimit must be at least 1.");
        }

        if (string.IsNullOrWhiteSpace(options.Sessions.CookieName) || options.TablePrefix is null)
        {
            failures.Add("Sessions.CookieName and TablePrefix are required.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private static void CheckJwt(IdentityJwtOptions jwt, List<string> failures)
    {
        if (string.IsNullOrEmpty(jwt.SigningKey) || Encoding.UTF8.GetByteCount(jwt.SigningKey) < IdentityJwtOptions.MinimumSigningKeyBytes)
        {
            failures.Add($"Jwt.SigningKey is required and must be at least {IdentityJwtOptions.MinimumSigningKeyBytes} bytes long.");
        }

        if (string.IsNullOrWhiteSpace(jwt.Issuer) || string.IsNullOrWhiteSpace(jwt.Audience))
        {
            failures.Add("Jwt.Issuer and Jwt.Audience are required.");
        }
    }

    private static void CheckDurations(LyraIdentityOptions options, List<string> failures)
    {
        TimeSpan[] durations =
        [
            options.Jwt.AccessTokenLifetime, options.Sessions.IdleTimeout, options.Sessions.AbsoluteLifetime, options.Sessions.CleanupInterval,
            options.Lockout.Duration, options.RateLimiting.Window, options.Email.ResetTokenLifetime, options.Email.ConfirmationTokenLifetime,
            options.TwoFactor.LoginTokenLifetime,
        ];
        if (durations.Any(duration => duration <= TimeSpan.Zero) || options.Jwt.ClockSkew < TimeSpan.Zero || options.Sessions.Retention < TimeSpan.Zero)
        {
            failures.Add("Every lifetime, duration and interval of the identity options must be positive.");
        }

        if (options.Sessions.ReuseGrace < TimeSpan.Zero || options.Sessions.ReuseGrace > IdentitySessionOptions.MaximumReuseGrace)
        {
            failures.Add($"Sessions.ReuseGrace must be between zero and {IdentitySessionOptions.MaximumReuseGrace.TotalSeconds:0} seconds.");
        }

        if (options.Impersonation.Duration < TimeSpan.FromMinutes(1) || options.Impersonation.Duration > IdentityImpersonationOptions.MaximumDuration)
        {
            failures.Add($"Impersonation.Duration must be between one minute and {IdentityImpersonationOptions.MaximumDuration.TotalHours:0} hours.");
        }
    }

    // Open registration without required confirmation lets anyone register a bootstrap address before its owner does.
    private static void CheckBootstrap(LyraIdentityOptions options, bool senderRegistered, List<string> failures)
    {
        if (options.BootstrapAdministrators.Count > 0 && options.RegistrationOpen
            && !IdentityFeatureState.IsConfirmationRequired(options.Email.ConfirmationMode, senderRegistered))
        {
            failures.Add(
                "BootstrapAdministrators is set while registration is open and e-mail confirmation is not required: anyone could register a bootstrap "
                + "address first. Register an IIdentityEmailSender with Email.ConfirmationMode Automatic or Required, or set RegistrationOpen to false.");
        }
    }

    private static void CheckEmail(IdentityEmailOptions email, bool senderRegistered, List<string> failures)
    {
        if (email.ConfirmationMode == EmailConfirmationMode.Required && !senderRegistered)
        {
            failures.Add("Email.ConfirmationMode is Required but no IIdentityEmailSender is registered.");
        }

        var validBase = Uri.TryCreate(email.PublicBaseUrl, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);
        if (senderRegistered && !validBase)
        {
            failures.Add("Email.PublicBaseUrl must be an absolute http(s) address when an IIdentityEmailSender is registered.");
        }

        if (!email.ResetPasswordPath.StartsWith('/') || !email.ConfirmEmailPath.StartsWith('/'))
        {
            failures.Add("Email.ResetPasswordPath and Email.ConfirmEmailPath must start with '/'.");
        }
    }
}
