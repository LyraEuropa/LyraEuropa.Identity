using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace LyraEuropa.Identity.Internal;

/// <summary>Time-based one-time passwords (RFC 6238 over RFC 4226, HMAC SHA-1, 30-second steps).</summary>
internal static class TotpAlgorithm
{
    public const int StepSeconds = 30;
    public const int Digits = 6;

    public static long StepAt(DateTimeOffset instant) => instant.ToUnixTimeSeconds() / StepSeconds;

    public static string Compute(byte[] secret, long step, int digits = Digits)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(secret, counter, hash);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        var modulo = (int)Math.Pow(10, digits);
        return (binary % modulo).ToString(CultureInfo.InvariantCulture).PadLeft(digits, '0');
    }

    /// <summary>The step, among the current one and its two neighbours, whose code is <paramref name="code"/>; the latest wins.</summary>
    public static long? MatchStep(byte[] secret, string code, long currentStep)
    {
        if (code.Length != Digits || !code.All(char.IsAsciiDigit))
        {
            return null;
        }

        var expected = Encoding.ASCII.GetBytes(code);
        long? match = null;
        for (var step = currentStep + 1; step >= currentStep - 1; step--)
        {
            // Every candidate is compared, in constant time, so the timing says nothing about which step matched.
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Compute(secret, step)), expected))
            {
                match ??= step;
            }
        }

        return match;
    }
}
