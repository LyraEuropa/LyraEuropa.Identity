namespace LyraEuropa.Identity.Data;

/// <summary>One permission key granted by a role.</summary>
public sealed class LyraRolePermission
{
    /// <summary>Role granting the permission.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Permission key, declared by the application.</summary>
    public string Permission { get; set; } = string.Empty;
}
