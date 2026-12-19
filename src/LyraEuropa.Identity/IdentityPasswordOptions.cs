namespace LyraEuropa.Identity;

/// <summary>Password rules.</summary>
public sealed class IdentityPasswordOptions
{
    /// <summary>Maximum number of characters of a password, fixed so hashing cost stays bounded.</summary>
    public const int MaximumLength = 128;

    /// <summary>Minimum number of characters of a password. Default: 10.</summary>
    public int MinimumLength { get; set; } = 10;
}
