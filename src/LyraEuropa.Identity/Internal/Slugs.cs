using System.Globalization;
using System.Text;

namespace LyraEuropa.Identity.Internal;

/// <summary>URL-safe names: lower-case ASCII letters and digits separated by single dashes.</summary>
internal static class Slugs
{
    private const int MaximumLength = 100;

    public static string From(string name)
    {
        var builder = new StringBuilder(name.Length);
        foreach (var character in name.Normalize(NormalizationForm.FormD))
        {
            if (char.IsAsciiLetterOrDigit(character))
            {
                builder.Append(char.ToLowerInvariant(character));
            }
            else if (CharUnicodeInfo.GetUnicodeCategory(character) != UnicodeCategory.NonSpacingMark && builder.Length > 0 && builder[^1] != '-')
            {
                builder.Append('-');
            }
        }

        var slug = builder.ToString().Trim('-');
        slug = slug.Length > MaximumLength ? slug[..MaximumLength].TrimEnd('-') : slug;
        return slug.Length == 0 ? "organization" : slug;
    }
}
