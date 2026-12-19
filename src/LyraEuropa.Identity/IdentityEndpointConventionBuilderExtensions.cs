using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;

namespace LyraEuropa.Identity;

/// <summary>Protects application endpoints with identity permissions.</summary>
public static class IdentityEndpointConventionBuilderExtensions
{
    /// <summary>
    /// Requires a signed-in user holding <paramref name="permission"/> in the current organization (organization header).
    /// For a permission on one resource, call <see cref="IAuthorizationService"/> with an <see cref="IdentityResource"/> inside the endpoint.
    /// </summary>
    /// <typeparam name="TBuilder">Endpoint convention builder.</typeparam>
    /// <param name="builder">Endpoint or group to protect.</param>
    /// <param name="permission">Declared permission key.</param>
    /// <returns>The same builder.</returns>
    public static TBuilder RequireIdentityPermission<TBuilder>(this TBuilder builder, string permission)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(permission);
        var policy = new AuthorizationPolicyBuilder(LyraIdentityDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .AddRequirements(new IdentityPermissionRequirement(permission))
            .Build();
        return builder.RequireAuthorization(policy);
    }
}
