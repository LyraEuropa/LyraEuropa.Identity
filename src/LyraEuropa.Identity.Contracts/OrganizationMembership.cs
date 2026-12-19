namespace LyraEuropa.Identity.Contracts;

/// <summary>One organization of the signed-in user.</summary>
/// <param name="OrganizationId">Organization identifier.</param>
/// <param name="Name">Organization name.</param>
/// <param name="Slug">URL-safe organization name.</param>
/// <param name="Roles">Names of the roles the user holds in this organization.</param>
public sealed record OrganizationMembership(Guid OrganizationId, string Name, string Slug, IReadOnlyList<string> Roles)
{
    /// <summary>
    /// True when the user may manage the members of this organization: an administrator of the whole application, an owner without
    /// authorization mode, a holder of the manage-organization permission there otherwise. Clients use it to offer member management and
    /// "view as"; the server checks every such request again.
    /// </summary>
    public bool Manages { get; init; }
}
