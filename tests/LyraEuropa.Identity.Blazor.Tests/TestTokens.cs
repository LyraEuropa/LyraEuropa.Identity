using System.Text;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>Builds tokens shaped like the server's; the client only reads their payload.</summary>
internal static class TestTokens
{
    // A serial above zero adds the claims that differ in every token the server issues: identifier and times.
    internal static string For(string userId, string name, string email, bool administrator = false, int serial = 0)
    {
        var admin = administrator ? ",\"oe_admin\":\"true\"" : string.Empty;
        var issued = 1_767_254_400 + serial;
        var perToken = serial > 0 ? $$""","jti":"t{{serial}}","iat":{{issued}},"nbf":{{issued}},"exp":{{issued + 900}}""" : string.Empty;
        var payload = $$"""{"sub":"{{userId}}","name":"{{name}}","email":"{{email}}"{{admin}},"role":["reader","writer"]{{perToken}}}""";
        return $"{Encode("""{"alg":"HS256","typ":"JWT"}""")}.{Encode(payload)}.signature";
    }

    /// <summary>A token of a user viewed as by another one: the actor claim is the JSON object the server writes, or any raw value.</summary>
    internal static string Impersonating(string userId, string name, string email, string actorJson) =>
        $"{Encode("""{"alg":"HS256","typ":"JWT"}""")}.{Encode($$"""{"sub":"{{userId}}","name":"{{name}}","email":"{{email}}","act":{{actorJson}},"oe_imp":"i1"}""")}.signature";

    internal const string AdminActor = """{"sub":"admin","name":"Admin","email":"admin@example.test"}""";

    private static string Encode(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
