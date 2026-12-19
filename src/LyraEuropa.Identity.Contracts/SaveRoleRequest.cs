namespace LyraEuropa.Identity.Contracts;

/// <summary>Creates or changes a role.</summary>
/// <param name="Name">Role name.</param>
/// <param name="Permissions">Permission keys granted by the role; each must be declared by the application.</param>
public sealed record SaveRoleRequest(string Name, IReadOnlyList<string> Permissions);
