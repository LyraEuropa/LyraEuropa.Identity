namespace LyraEuropa.Identity.Data;

/// <summary>A named set of permissions, held application-wide or in an organization.</summary>
public sealed class LyraRole
{
    /// <summary>Role identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Unique role name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>True for the role given to the creator of an organization.</summary>
    public bool IsOwnerRole { get; set; }

    /// <summary>Creation date (UTC).</summary>
    public DateTime CreatedAt { get; set; }
}
