namespace LyraEuropa.Identity.Data;

/// <summary>Membership of a user in an organization.</summary>
public sealed class LyraOrganizationMember
{
    /// <summary>Organization.</summary>
    public Guid OrganizationId { get; set; }

    /// <summary>Member.</summary>
    public Guid UserId { get; set; }

    /// <summary>Date (UTC) the user joined.</summary>
    public DateTime JoinedAt { get; set; }
}
