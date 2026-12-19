using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Gives the administrator flag to the configured addresses once, and only once the address is confirmed, so registering with
/// someone else's address grants nothing. The promotion is stamped in <see cref="LyraUser.BootstrapAppliedAt"/>: an account the
/// list already promoted is never promoted again, so an administrator flag removed later stays removed.
/// </summary>
internal sealed class BootstrapAdministrators(IOptions<LyraIdentityOptions> options, TimeProvider time)
{
    public IReadOnlyCollection<string> NormalizedEmails =>
        [.. options.Value.BootstrapAdministrators.Where(InputRules.IsValidEmail).Select(InputRules.NormalizeEmail).Distinct(StringComparer.Ordinal)];

    /// <summary>Promotes the account when its confirmed address is listed and the list never applied to it; true when it did.</summary>
    public bool Apply(LyraUser user)
    {
        var eligible = user.BootstrapAppliedAt is null
            && user.EmailConfirmed
            && NormalizedEmails.Contains(user.NormalizedEmail, StringComparer.Ordinal);
        if (eligible)
        {
            user.IsAdministrator = true;
            user.BootstrapAppliedAt = time.GetUtcNow().UtcDateTime;
        }

        return eligible;
    }
}
