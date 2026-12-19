namespace LyraEuropa.Identity;

/// <summary>A resource of the application a permission can be granted on, for example one project.</summary>
/// <param name="Type">Kind of resource, for example <c>project</c>.</param>
/// <param name="Id">Identifier of the resource, as the application writes it.</param>
/// <param name="OrganizationId">
/// Organization the resource belongs to, or null for a resource outside any organization. When set, the permission is refused
/// unless the request works in that same organization, so a member of one organization cannot reach another organization's
/// resource by naming its identifier. Applications with organizations should always set it.
/// </param>
public sealed record IdentityResource(string Type, string Id, Guid? OrganizationId = null);
