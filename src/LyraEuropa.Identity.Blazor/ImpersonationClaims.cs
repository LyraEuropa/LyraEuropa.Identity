using System.Security.Claims;
using System.Text.Json;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Reads, for display, who really acts while the user views the application as someone else.</summary>
public static class ImpersonationClaims
{
    /// <summary>
    /// The real user while the principal views the application as another one, read from the RFC 8693 <c>act</c> claim; null when the
    /// principal acts as itself. A claim that cannot be read still marks an impersonation, with an empty name and address. Display only:
    /// the server decides every right.
    /// </summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The actor, or null.</returns>
    public static ImpersonationActor? ReadActor(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var claim = principal.FindFirst(IdentityClaimTypes.Actor)?.Value;
        if (claim is null)
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(claim);
            return document.RootElement.ValueKind == JsonValueKind.Object
                ? new ImpersonationActor(Text(document.RootElement, IdentityClaimTypes.Name), Text(document.RootElement, IdentityClaimTypes.Email))
                : ImpersonationActor.Unknown;
        }
        catch (JsonException)
        {
            // Not JSON: still an impersonation, shown without a name.
            return ImpersonationActor.Unknown;
        }
    }

    private static string Text(JsonElement actor, string property) =>
        actor.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString()! : string.Empty;
}

/// <summary>The real user behind an impersonation.</summary>
/// <param name="Name">Display name, empty when unknown.</param>
/// <param name="Email">E-mail address, empty when unknown.</param>
public sealed record ImpersonationActor(string Name, string Email)
{
    internal static ImpersonationActor Unknown { get; } = new(string.Empty, string.Empty);
}
