namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>One captured e-mail.</summary>
public sealed record SentEmail(string Kind, string Email, string Link)
{
    public string Token => Uri.UnescapeDataString(Link[(Link.IndexOf("token=", StringComparison.Ordinal) + "token=".Length)..]);
}
