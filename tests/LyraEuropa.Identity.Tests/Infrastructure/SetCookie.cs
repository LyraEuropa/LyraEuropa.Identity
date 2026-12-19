namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>A parsed Set-Cookie header, attributes in lower case.</summary>
public sealed record SetCookie(string Name, string Value, IReadOnlyDictionary<string, string> Attributes)
{
    public static SetCookie Parse(string header)
    {
        var parts = header.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var pair = parts[0].Split('=', 2);
        var attributes = parts.Skip(1)
            .Select(part => part.Split('=', 2))
            .ToDictionary(attribute => attribute[0].ToLowerInvariant(), attribute => attribute.Length > 1 ? attribute[1] : string.Empty);
        return new SetCookie(pair[0], pair.Length > 1 ? pair[1] : string.Empty, attributes);
    }
}
