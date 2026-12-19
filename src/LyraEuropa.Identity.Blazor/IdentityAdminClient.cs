using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Typed client of the administration routes; the server answers 403 to a user who is not an administrator.</summary>
public sealed class IdentityAdminClient
{
    private readonly IdentityTransport _transport;

    /// <summary>Creates the client.</summary>
    /// <param name="httpClientFactory">Factory of the identity HTTP clients.</param>
    /// <param name="options">Client settings.</param>
    public IdentityAdminClient(IHttpClientFactory httpClientFactory, IOptions<LyraIdentityClientOptions> options) =>
        _transport = new IdentityTransport(httpClientFactory, options);

    /// <summary>One page of users, optionally filtered by e-mail address or name.</summary>
    /// <param name="skip">Users to skip.</param>
    /// <param name="take">Users to return.</param>
    /// <param name="search">Text searched in the address and the name, or null.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<PagedResult<UserSummary>>> ListUsersAsync(int skip, int take, string? search, CancellationToken cancellationToken = default)
    {
        var query = $"{IdentityRoutes.Users}?skip={skip}&take={take}";
        if (!string.IsNullOrWhiteSpace(search))
        {
            query += $"&search={Uri.EscapeDataString(search)}";
        }

        return Get<PagedResult<UserSummary>>(query, cancellationToken);
    }

    /// <summary>Disables or enables an account; disabling closes its sessions.</summary>
    /// <param name="userId">The account.</param>
    /// <param name="disabled">True to disable.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<UserSummary>> SetDisabledAsync(Guid userId, bool disabled, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<UserSummary>(IdentityHttpClients.Authorized, HttpMethod.Post,
            Route(disabled ? IdentityRoutes.UserDisable : IdentityRoutes.UserEnable, userId), null, cancellationToken);

    /// <summary>Gives or takes the administrator flag.</summary>
    /// <param name="userId">The account.</param>
    /// <param name="administrator">True to give it.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<UserSummary>> SetAdministratorAsync(Guid userId, bool administrator, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<UserSummary>(IdentityHttpClients.Authorized, administrator ? HttpMethod.Post : HttpMethod.Delete,
            Route(IdentityRoutes.UserAdministrator, userId), null, cancellationToken);

    /// <summary>Sends a password reset link to the account.</summary>
    /// <param name="userId">The account.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> SendPasswordResetAsync(Guid userId, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Post, Route(IdentityRoutes.UserPasswordReset, userId), null, cancellationToken);

    /// <summary>
    /// Turns off the authenticator of a user who lost it: deletes the secret and the recovery codes and closes the user's sessions. The
    /// server refuses it on one's own account.
    /// </summary>
    /// <param name="userId">The account.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<UserSummary>> ResetTwoFactorAsync(Guid userId, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<UserSummary>(IdentityHttpClients.Authorized, HttpMethod.Delete, Route(IdentityRoutes.UserTwoFactor, userId), null, cancellationToken);

    /// <summary>Permission keys declared by the application.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<List<string>>> ListPermissionsAsync(CancellationToken cancellationToken = default) =>
        Get<List<string>>(IdentityRoutes.Permissions, cancellationToken);

    /// <summary>Roles and their permissions.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<List<RoleSummary>>> ListRolesAsync(CancellationToken cancellationToken = default) =>
        Get<List<RoleSummary>>(IdentityRoutes.Roles, cancellationToken);

    /// <summary>Creates a role.</summary>
    /// <param name="request">Name and permissions.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<RoleSummary>> CreateRoleAsync(SaveRoleRequest request, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<RoleSummary>(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.Roles, request, cancellationToken);

    /// <summary>Changes a role.</summary>
    /// <param name="roleId">The role.</param>
    /// <param name="request">Name and permissions.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<RoleSummary>> UpdateRoleAsync(Guid roleId, SaveRoleRequest request, CancellationToken cancellationToken = default) =>
        _transport.SendAsync<RoleSummary>(IdentityHttpClients.Authorized, HttpMethod.Put, IdentityRoutes.Role.Replace("{roleId}", roleId.ToString(), StringComparison.Ordinal), request, cancellationToken);

    /// <summary>Deletes a role.</summary>
    /// <param name="roleId">The role.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> DeleteRoleAsync(Guid roleId, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Delete, IdentityRoutes.Role.Replace("{roleId}", roleId.ToString(), StringComparison.Ordinal), null, cancellationToken);

    /// <summary>Gives a role to a user.</summary>
    /// <param name="request">User, role and organization.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> AssignRoleAsync(AssignRoleRequest request, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.RoleAssignments, request, cancellationToken);

    /// <summary>Takes a role from a user.</summary>
    /// <param name="request">User, role and organization.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> UnassignRoleAsync(AssignRoleRequest request, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Delete, IdentityRoutes.RoleAssignments, request, cancellationToken);

    /// <summary>Resource grants of a user.</summary>
    /// <param name="userId">The user.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<List<ResourcePermissionGrant>>> ListResourceGrantsAsync(Guid userId, CancellationToken cancellationToken = default) =>
        Get<List<ResourcePermissionGrant>>($"{IdentityRoutes.ResourcePermissions}?userId={userId}", cancellationToken);

    /// <summary>Grants one permission on one resource.</summary>
    /// <param name="grant">The grant.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> GrantAsync(ResourcePermissionGrant grant, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.ResourcePermissions, grant, cancellationToken);

    /// <summary>Removes a grant.</summary>
    /// <param name="grant">The grant.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> RevokeAsync(ResourcePermissionGrant grant, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(IdentityHttpClients.Authorized, HttpMethod.Delete, IdentityRoutes.ResourcePermissions, grant, cancellationToken);

    private Task<IdentityCallResult<T>> Get<T>(string route, CancellationToken cancellationToken) =>
        _transport.SendAsync<T>(IdentityHttpClients.Authorized, HttpMethod.Get, route, null, cancellationToken);

    private static string Route(string template, Guid userId) => template.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);
}
