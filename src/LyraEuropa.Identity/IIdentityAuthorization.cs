namespace LyraEuropa.Identity;

/// <summary>Answers whether a user may do something, following the configured authorization mode.</summary>
public interface IIdentityAuthorization
{
    /// <summary>
    /// True when the user holds the permission. A disabled or unknown user holds nothing; an administrator holds everything.
    /// With organizations enabled and an organization given, the user must be a member of it, and only the roles and resource grants
    /// held in that organization count (without an organization, only the application-wide ones). A resource carrying an
    /// <see cref="IdentityResource.OrganizationId"/> other than the given organization is always refused, administrators excepted.
    /// </summary>
    /// <param name="userId">User identifier.</param>
    /// <param name="permission">Declared permission key.</param>
    /// <param name="organizationId">Organization the request works in, or null.</param>
    /// <param name="resource">Resource the permission is asked on, or null.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>True when allowed.</returns>
    Task<bool> HasPermissionAsync(Guid userId, string permission, Guid? organizationId = null, IdentityResource? resource = null, CancellationToken cancellationToken = default);

    /// <summary>True when the user is an enabled administrator of the whole application.</summary>
    /// <param name="userId">User identifier.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>True for an administrator.</returns>
    Task<bool> IsAdministratorAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>True when the user is a member of the organization.</summary>
    /// <param name="userId">User identifier.</param>
    /// <param name="organizationId">Organization identifier.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>True for a member.</returns>
    Task<bool> IsMemberAsync(Guid userId, Guid organizationId, CancellationToken cancellationToken = default);
}
