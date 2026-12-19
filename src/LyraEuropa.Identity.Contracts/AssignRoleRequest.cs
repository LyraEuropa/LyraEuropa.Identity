namespace LyraEuropa.Identity.Contracts;

/// <summary>Gives a role to a user, application-wide or in one organization.</summary>
/// <param name="UserId">User identifier.</param>
/// <param name="RoleId">Role identifier.</param>
/// <param name="OrganizationId">Organization, or null for an application-wide role.</param>
public sealed record AssignRoleRequest(Guid UserId, Guid RoleId, Guid? OrganizationId);
