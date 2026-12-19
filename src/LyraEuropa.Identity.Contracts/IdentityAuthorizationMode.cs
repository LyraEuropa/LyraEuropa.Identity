namespace LyraEuropa.Identity.Contracts;

/// <summary>How the server decides what a signed-in user may do.</summary>
public enum IdentityAuthorizationMode
{
    /// <summary>Every signed-in user may do everything; only administration pages stay reserved to administrators.</summary>
    None = 0,

    /// <summary>Permissions come from roles, held application-wide or in an organization.</summary>
    Roles = 1,

    /// <summary>Permissions come from roles and from grants on single resources (for example one project).</summary>
    ResourcePermissions = 2,
}
