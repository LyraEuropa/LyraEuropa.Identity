namespace LyraEuropa.Identity.Data;

/// <summary>One permission on one resource, granted to one user, application-wide or in one organization.</summary>
public sealed class LyraResourceGrant
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>User receiving the permission.</summary>
    public Guid UserId { get; set; }

    /// <summary>
    /// Organization the grant was made in (the organization of the granting request), or null for an application-wide grant.
    /// A grant only counts in requests working in that same organization, and it is deleted when the user leaves the organization.
    /// </summary>
    public Guid? OrganizationId { get; set; }

    /// <summary>Kind of resource, chosen by the application.</summary>
    public string ResourceType { get; set; } = string.Empty;

    /// <summary>Resource identifier, as the application writes it.</summary>
    public string ResourceId { get; set; } = string.Empty;

    /// <summary>Permission key, declared by the application.</summary>
    public string Permission { get; set; } = string.Empty;

    /// <summary>Grant date (UTC).</summary>
    public DateTime CreatedAt { get; set; }
}
