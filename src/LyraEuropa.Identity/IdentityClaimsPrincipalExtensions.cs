using System.Security.Claims;
using System.Text.Json;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity;

/// <summary>Reads the identity claims of a signed-in user.</summary>
public static class IdentityClaimsPrincipalExtensions
{
    /// <summary>User identifier of the access token, or null when the principal is anonymous or not issued by this server.</summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The user identifier, or null.</returns>
    public static Guid? GetIdentityUserId(this ClaimsPrincipal principal) => ReadGuid(principal, IdentityClaimTypes.UserId);

    /// <summary>Session identifier of the access token, or null.</summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The session identifier, or null.</returns>
    public static Guid? GetIdentitySessionId(this ClaimsPrincipal principal) => ReadGuid(principal, IdentityClaimTypes.SessionId);

    /// <summary>
    /// Identifier of the real user while the principal views the application as another one (the <c>sub</c> of the RFC 8693
    /// <see cref="IdentityClaimTypes.Actor"/> claim), or null when the principal acts as itself. Audit trails record this user.
    /// </summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The actor identifier, or null.</returns>
    public static Guid? GetIdentityActorId(this ClaimsPrincipal principal)
    {
        var actor = ReadClaim(principal, IdentityClaimTypes.Actor);
        if (actor is null)
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(actor);
            return document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("sub", out var subject)
                && subject.ValueKind == JsonValueKind.String
                && Guid.TryParse(subject.GetString(), out var value)
                ? value
                : null;
        }
        catch (JsonException)
        {
            // Not a JSON object: no actor this server issued.
            return null;
        }
    }

    /// <summary>Identifier of the running impersonation, or null when the principal acts as itself.</summary>
    /// <param name="principal">Current user.</param>
    /// <returns>The impersonation identifier, or null.</returns>
    public static Guid? GetIdentityImpersonationId(this ClaimsPrincipal principal) => ReadGuid(principal, IdentityClaimTypes.Impersonation);

    /// <summary>
    /// True while the principal views the application as another user: it carries an actor or an impersonation claim, whatever their
    /// value, so a malformed claim never passes for a plain session. An application refuses its own sensitive actions then (see
    /// <c>RequireNoImpersonation</c>).
    /// </summary>
    /// <param name="principal">Current user.</param>
    /// <returns>True during an impersonation.</returns>
    public static bool IsIdentityImpersonation(this ClaimsPrincipal principal) =>
        ReadClaim(principal, IdentityClaimTypes.Impersonation) is not null || ReadClaim(principal, IdentityClaimTypes.Actor) is not null;

    private static Guid? ReadGuid(ClaimsPrincipal principal, string claimType) =>
        Guid.TryParse(ReadClaim(principal, claimType), out var value) ? value : null;

    private static string? ReadClaim(ClaimsPrincipal principal, string claimType)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return principal.Identity?.IsAuthenticated == true ? principal.FindFirst(claimType)?.Value : null;
    }
}
