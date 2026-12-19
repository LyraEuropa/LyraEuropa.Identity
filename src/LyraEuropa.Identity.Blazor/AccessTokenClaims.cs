using System.Collections.Frozen;
using System.Security.Claims;
using System.Text.Json;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Reads the claims of an access token for display. The server validates the token; the client never trusts it for security.</summary>
internal static class AccessTokenClaims
{
    internal const string AuthenticationType = "LyraIdentity";

    // Claims that differ in every token the server issues, whoever the user is.
    private static readonly FrozenSet<string> PerTokenClaims = FrozenSet.Create(StringComparer.Ordinal, "jti", "iat", "nbf", "exp");

    internal static ClaimsPrincipal ToPrincipal(string? accessToken)
    {
        if (string.IsNullOrEmpty(accessToken))
        {
            return new ClaimsPrincipal(new ClaimsIdentity());
        }

        var claims = ReadPayload(accessToken);
        var identity = new ClaimsIdentity(claims, AuthenticationType, IdentityClaimTypes.Name, "role");
        return new ClaimsPrincipal(identity);
    }

    /// <summary>True when two tokens carry the same claims, apart from the identifier and times every new token has.</summary>
    internal static bool DescribeTheSameUser(string first, string second) =>
        UserClaims(first).SequenceEqual(UserClaims(second), StringComparer.Ordinal);

    private static IEnumerable<string> UserClaims(string accessToken) =>
        ReadPayload(accessToken)
            .Where(claim => !PerTokenClaims.Contains(claim.Type))
            .Select(claim => claim.Type + "\n" + claim.Value)
            .Order(StringComparer.Ordinal);

    private static List<Claim> ReadPayload(string accessToken)
    {
        var parts = accessToken.Split('.');
        if (parts.Length != 3)
        {
            throw new FormatException("The access token is not a JSON web token.");
        }

        using var document = JsonDocument.Parse(DecodeBase64Url(parts[1]));
        var claims = new List<Claim>();
        foreach (var property in document.RootElement.EnumerateObject())
        {
            AddClaims(claims, property);
        }

        return claims;
    }

    private static void AddClaims(List<Claim> claims, JsonProperty property)
    {
        if (property.Value.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in property.Value.EnumerateArray())
            {
                claims.Add(new Claim(property.Name, ValueText(item)));
            }

            return;
        }

        claims.Add(new Claim(property.Name, ValueText(property.Value)));
    }

    private static string ValueText(JsonElement value) =>
        value.ValueKind == JsonValueKind.String ? value.GetString()! : value.GetRawText();

    private static byte[] DecodeBase64Url(string segment)
    {
        var text = segment.Replace('-', '+').Replace('_', '/');
        text = text.PadRight(text.Length + ((4 - (text.Length % 4)) % 4), '=');
        return Convert.FromBase64String(text);
    }
}
