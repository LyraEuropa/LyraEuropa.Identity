namespace LyraEuropa.Identity;

/// <summary>Optional organizations.</summary>
public sealed class IdentityOrganizationOptions
{
    /// <summary>True when users belong to organizations and requests name one with the organization header. Default: false.</summary>
    public bool Enabled { get; set; }

    /// <summary>True when any signed-in user can create an organization; otherwise only administrators. Default: true.</summary>
    public bool AnyUserCanCreate { get; set; } = true;

    /// <summary>Name of the owner role created at startup and given to the creator of an organization. Default: <c>Owner</c>.</summary>
    public string OwnerRoleName { get; set; } = "Owner";
}
