namespace LyraEuropa.Identity.Internal;

/// <summary>A role name held by a user, application-wide or in one organization.</summary>
internal sealed record HeldRole(Guid UserId, Guid? OrganizationId, string Name);
