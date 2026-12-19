using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity;

/// <summary>
/// Requires one permission. Used by <c>RequireIdentityPermission</c> on endpoints, and with <see cref="IAuthorizationService"/>
/// and an <see cref="IdentityResource"/> to check a permission on one resource.
/// </summary>
/// <param name="permission">Declared permission key.</param>
public sealed class IdentityPermissionRequirement(string permission) : IAuthorizationRequirement
{
    /// <summary>Required permission key.</summary>
    public string Permission { get; } = permission;
}
