namespace LyraEuropa.Identity;

/// <summary>Permission keys declared by the application. A role or a resource grant can only carry a declared key.</summary>
public sealed class IdentityPermissionRegistry
{
    private const int MaximumKeyLength = 200;
    private readonly HashSet<string> keys = new(StringComparer.Ordinal) { IdentityPermissions.ManageOrganization };

    /// <summary>Declared keys, the built-in ones included.</summary>
    public IReadOnlyCollection<string> Keys => keys;

    /// <summary>Declares permission keys, for example <c>project.read</c>.</summary>
    /// <param name="permissionKeys">Keys to declare: non-empty, at most 200 characters, no white space.</param>
    /// <returns>The same registry.</returns>
    public IdentityPermissionRegistry Declare(params string[] permissionKeys)
    {
        ArgumentNullException.ThrowIfNull(permissionKeys);
        foreach (var key in permissionKeys)
        {
            if (string.IsNullOrWhiteSpace(key) || key.Length > MaximumKeyLength || key.Any(char.IsWhiteSpace))
            {
                throw new ArgumentException($"Invalid permission key '{key}'.", nameof(permissionKeys));
            }

            keys.Add(key);
        }

        return this;
    }

    /// <summary>True when the key was declared.</summary>
    /// <param name="permissionKey">Key to check.</param>
    /// <returns>True for a declared key.</returns>
    public bool IsDeclared(string? permissionKey) => permissionKey is not null && keys.Contains(permissionKey);
}
