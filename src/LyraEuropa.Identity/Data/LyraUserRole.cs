namespace LyraEuropa.Identity.Data;

/// <summary>A role held by a user, application-wide or in one organization.</summary>
public sealed class LyraUserRole
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>User holding the role.</summary>
    public Guid UserId { get; set; }

    /// <summary>Role held.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Organization the role is held in, null for an application-wide role.</summary>
    public Guid? OrganizationId { get; set; }
}
