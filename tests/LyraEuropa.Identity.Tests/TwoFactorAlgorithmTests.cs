using System.Text;

namespace LyraEuropa.Identity.Tests;

/// <summary>The authenticator primitives on published vectors: base 32 of RFC 4648 and the one-time passwords of RFC 6238.</summary>
public sealed class TwoFactorAlgorithmTests
{
    // The SHA-1 secret of the RFC 6238 test vectors.
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData("", "")]
    [InlineData("f", "MY")]
    [InlineData("fo", "MZXQ")]
    [InlineData("foo", "MZXW6")]
    [InlineData("foob", "MZXW6YQ")]
    [InlineData("fooba", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI")]
    public void Base32_encodes_the_rfc_vectors_without_padding_and_decodes_them_back(string text, string encoded)
    {
        var bytes = Encoding.ASCII.GetBytes(text);

        Assert.Equal(encoded, Base32.Encode(bytes));
        Assert.Equal(bytes, Base32.Decode(encoded));
    }

    [Fact]
    public void Base32_decodes_padded_spaced_and_lower_case_text()
    {
        Assert.Equal(Encoding.ASCII.GetBytes("foobar"), Base32.Decode("mzxw 6ytb oi======"));
    }

    [Theory]
    [InlineData("MZXW1")]
    [InlineData("MZXW8")]
    [InlineData("MZ-XW")]
    public void Base32_refuses_a_character_outside_its_alphabet(string text)
    {
        Assert.Throws<FormatException>(() => Base32.Decode(text));
    }

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    public void Totp_computes_the_rfc_6238_sha1_vectors(long unixSeconds, string expected)
    {
        var step = TotpAlgorithm.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixSeconds));

        Assert.Equal(expected, TotpAlgorithm.Compute(RfcSecret, step, digits: 8));
    }

    [Theory]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12a456")]
    [InlineData("١٢٣٤٥٦")]
    public void Totp_refuses_a_code_that_is_not_six_ascii_digits(string code)
    {
        Assert.Null(TotpAlgorithm.MatchStep(RfcSecret, code, 1000));
    }

    [Fact]
    public void Totp_matches_the_current_step_and_its_two_neighbours_only()
    {
        const long current = 50_000;

        Assert.Equal(current - 1, TotpAlgorithm.MatchStep(RfcSecret, TotpAlgorithm.Compute(RfcSecret, current - 1), current));
        Assert.Equal(current, TotpAlgorithm.MatchStep(RfcSecret, TotpAlgorithm.Compute(RfcSecret, current), current));
        Assert.Equal(current + 1, TotpAlgorithm.MatchStep(RfcSecret, TotpAlgorithm.Compute(RfcSecret, current + 1), current));
        Assert.Null(TotpAlgorithm.MatchStep(RfcSecret, TotpAlgorithm.Compute(RfcSecret, current + 2), current));
        Assert.Null(TotpAlgorithm.MatchStep(RfcSecret, TotpAlgorithm.Compute(RfcSecret, current - 2), current));
    }

    [Fact]
    public void Totp_answers_the_latest_step_when_two_steps_of_the_window_share_the_code()
    {
        // Steps 910737 and 910738 of this secret both give 911617 (found by searching the steps once).
        const long first = 910_737;
        Assert.Equal("911617", TotpAlgorithm.Compute(RfcSecret, first));
        Assert.Equal("911617", TotpAlgorithm.Compute(RfcSecret, first + 1));

        Assert.Equal(first + 1, TotpAlgorithm.MatchStep(RfcSecret, "911617", first));
        Assert.Equal(first + 1, TotpAlgorithm.MatchStep(RfcSecret, "911617", first + 1));
    }
}
