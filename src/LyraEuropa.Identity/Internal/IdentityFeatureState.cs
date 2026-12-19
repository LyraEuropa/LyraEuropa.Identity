using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Internal;

/// <summary>What the configuration and the registered services turn on.</summary>
internal sealed class IdentityFeatureState(IOptions<LyraIdentityOptions> options, IServiceProviderIsService services)
{
    public bool EmailSenderRegistered { get; } = services.IsService(typeof(IIdentityEmailSender));

    public bool EmailConfirmationRequired => IsConfirmationRequired(options.Value.Email.ConfirmationMode, EmailSenderRegistered);

    public static bool IsConfirmationRequired(EmailConfirmationMode mode, bool senderRegistered) => mode switch
    {
        EmailConfirmationMode.Required => true,
        EmailConfirmationMode.Automatic => senderRegistered,
        _ => false,
    };

    public IdentityFeatures ToContract()
    {
        var value = options.Value;
        return new IdentityFeatures(
            value.RegistrationOpen,
            EmailConfirmationRequired,
            EmailSenderRegistered,
            value.Organizations.Enabled,
            value.AuthorizationMode,
            value.TwoFactor.Enabled,
            value.Passwords.MinimumLength,
            value.Impersonation.Enabled)
        {
            ImpersonationByOrganizationManagers = value.Impersonation.Enabled && value.Impersonation.AllowOrganizationManagers
                && value.Organizations.Enabled,
        };
    }
}
