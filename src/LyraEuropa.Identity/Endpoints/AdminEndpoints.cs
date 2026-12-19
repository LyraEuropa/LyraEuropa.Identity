using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.Endpoints;

/// <summary>Administration of users, roles, role assignments and resource grants; administrators only.</summary>
internal static class AdminEndpoints
{
    public static void Map(RouteGroupBuilder group)
    {
        // The target of an impersonation is never an administrator; refusing the group as well keeps it closed whatever the rules become.
        var admin = group.MapGroup(string.Empty).RequireAuthorization(LyraIdentityDefaults.AdministratorPolicy).WithoutImpersonation();
        admin.MapGet(IdentityRoutes.Users, ListUsersAsync);
        admin.MapPost(IdentityRoutes.UserDisable, (Guid userId, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
            SetDisabledAsync(userId, true, user, users, cancellationToken));
        admin.MapPost(IdentityRoutes.UserEnable, (Guid userId, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
            SetDisabledAsync(userId, false, user, users, cancellationToken));
        admin.MapPost(IdentityRoutes.UserAdministrator, (Guid userId, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
            SetAdministratorAsync(userId, true, user, users, cancellationToken));
        admin.MapDelete(IdentityRoutes.UserAdministrator, (Guid userId, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
            SetAdministratorAsync(userId, false, user, users, cancellationToken));
        admin.MapPost(IdentityRoutes.UserPasswordReset, SendResetAsync);
        admin.MapDelete(IdentityRoutes.UserTwoFactor, async (Guid userId, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
            ProblemResults.From(await users.ResetTwoFactorAsync(CurrentUser.Id(user), userId, cancellationToken).ConfigureAwait(false), TypedResults.Ok));
        admin.MapGet(IdentityRoutes.Permissions, (IOptions<LyraIdentityOptions> options) =>
            TypedResults.Ok(options.Value.Permissions.Keys.Order(StringComparer.Ordinal).ToList()));
        MapRoles(admin);
        MapGrants(admin);
    }

    private static void MapRoles(RouteGroupBuilder admin)
    {
        admin.MapGet(IdentityRoutes.Roles, async (RoleService roles, CancellationToken cancellationToken) =>
            TypedResults.Ok(await roles.ListAsync(cancellationToken).ConfigureAwait(false)));
        admin.MapPost(IdentityRoutes.Roles, async (SaveRoleRequest? request, RoleService roles, CancellationToken cancellationToken) =>
            ProblemResults.From(await roles.CreateAsync(request, cancellationToken).ConfigureAwait(false), role => TypedResults.Created((string?)null, role)));
        admin.MapPut(IdentityRoutes.Role, async (Guid roleId, SaveRoleRequest? request, RoleService roles, CancellationToken cancellationToken) =>
            ProblemResults.From(await roles.UpdateAsync(roleId, request, cancellationToken).ConfigureAwait(false), TypedResults.Ok));
        admin.MapDelete(IdentityRoutes.Role, async (Guid roleId, RoleService roles, CancellationToken cancellationToken) =>
            ProblemResults.From(await roles.DeleteAsync(roleId, cancellationToken).ConfigureAwait(false), TypedResults.NoContent));
        admin.MapPost(IdentityRoutes.RoleAssignments, async (AssignRoleRequest? request, RoleService roles, CancellationToken cancellationToken) =>
            ProblemResults.From(await roles.AssignAsync(request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent));
        admin.MapDelete(IdentityRoutes.RoleAssignments, async ([FromBody] AssignRoleRequest? request, RoleService roles, CancellationToken cancellationToken) =>
            ProblemResults.From(await roles.UnassignAsync(request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent));
    }

    private static void MapGrants(RouteGroupBuilder admin)
    {
        admin.MapGet(IdentityRoutes.ResourcePermissions, async (Guid userId, ResourceGrantService grants, CancellationToken cancellationToken) =>
            ProblemResults.From(await grants.ListAsync(userId, cancellationToken).ConfigureAwait(false), TypedResults.Ok));
        admin.MapPost(IdentityRoutes.ResourcePermissions, async (ResourcePermissionGrant? request, ResourceGrantService grants, CancellationToken cancellationToken) =>
            ProblemResults.From(await grants.GrantAsync(request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent));
        admin.MapDelete(IdentityRoutes.ResourcePermissions, async ([FromBody] ResourcePermissionGrant? request, ResourceGrantService grants, CancellationToken cancellationToken) =>
            ProblemResults.From(await grants.RevokeAsync(request, cancellationToken).ConfigureAwait(false), TypedResults.NoContent));
    }

    private static async Task<IResult> ListUsersAsync(int? skip, int? take, string? search, AdminUserService users, CancellationToken cancellationToken) =>
        TypedResults.Ok(await users.ListAsync(skip, take, search, cancellationToken).ConfigureAwait(false));

    private static async Task<IResult> SetDisabledAsync(Guid userId, bool disabled, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
        ProblemResults.From(await users.SetDisabledAsync(CurrentUser.Id(user), userId, disabled, cancellationToken).ConfigureAwait(false), TypedResults.Ok);

    private static async Task<IResult> SetAdministratorAsync(Guid userId, bool administrator, ClaimsPrincipal user, AdminUserService users, CancellationToken cancellationToken) =>
        ProblemResults.From(await users.SetAdministratorAsync(CurrentUser.Id(user), userId, administrator, cancellationToken).ConfigureAwait(false), TypedResults.Ok);

    private static async Task<IResult> SendResetAsync(Guid userId, AdminUserService users, CancellationToken cancellationToken) =>
        ProblemResults.From(await users.SendResetAsync(userId, cancellationToken).ConfigureAwait(false), () => TypedResults.Accepted((string?)null));
}
