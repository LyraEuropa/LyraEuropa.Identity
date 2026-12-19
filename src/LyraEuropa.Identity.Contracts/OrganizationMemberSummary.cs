namespace LyraEuropa.Identity.Contracts;

/// <summary>One member of an organization.</summary>
/// <param name="UserId">User identifier.</param>
/// <param name="Email">E-mail address.</param>
/// <param name="DisplayName">Display name.</param>
/// <param name="Roles">Names of the roles held in the organization.</param>
public sealed record OrganizationMemberSummary(Guid UserId, string Email, string DisplayName, IReadOnlyList<string> Roles);
