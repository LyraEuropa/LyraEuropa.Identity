using System.Security.Cryptography;
using System.Text;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Recovery codes: 16 random characters of a 32-character alphabet (80 bits), shown as four groups of four.
/// A code is stored as HMAC-SHA256 over the user identifier and the normalized code. The HMAC key is 32 random bytes drawn for the user
/// each time codes are issued and stored encrypted with ASP.NET Core Data Protection (<see cref="Data.LyraUser.RecoveryCodeKey"/>):
/// a copy of the database alone neither reveals the codes nor allows guesses to be tested offline without the key ring, and the same
/// code text never hashes the same for two users. The approach needs no provider-specific feature and no key material outside the
/// Data Protection key ring.
/// </summary>
internal static class RecoveryCodes
{
    public const int Count = 10;
    public const int KeyBytes = 32;
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private const int GroupLength = 4;
    private const int Groups = 4;

    public static string Create()
    {
        var characters = new char[Groups * GroupLength];
        for (var index = 0; index < characters.Length; index++)
        {
            characters[index] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }

        var text = new string(characters);
        return string.Join('-', Enumerable.Range(0, Groups).Select(group => text.Substring(group * GroupLength, GroupLength)));
    }

    public static byte[] CreateKey() => RandomNumberGenerator.GetBytes(KeyBytes);

    public static string Normalize(string code) =>
        code.Replace("-", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal).Trim().ToUpperInvariant();

    /// <summary>Keyed hash of one code of one user, hexadecimal (64 characters).</summary>
    public static string Hash(ReadOnlySpan<byte> key, Guid userId, string code) =>
        Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes($"{userId:N}:{Normalize(code)}")));
}
