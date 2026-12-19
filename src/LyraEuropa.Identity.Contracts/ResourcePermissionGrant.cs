namespace LyraEuropa.Identity.Contracts;

/// <summary>Grants one permission on one resource to one user.</summary>
/// <param name="UserId">User identifier.</param>
/// <param name="ResourceType">Kind of resource, chosen by the application, for example project.</param>
/// <param name="ResourceId">Identifier of the resource, as the application writes it.</param>
/// <param name="Permission">Permission key; must be declared by the application.</param>
public sealed record ResourcePermissionGrant(Guid UserId, string ResourceType, string ResourceId, string Permission);
