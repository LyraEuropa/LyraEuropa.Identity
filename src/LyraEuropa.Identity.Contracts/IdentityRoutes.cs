namespace LyraEuropa.Identity.Contracts;

/// <summary>Routes of the identity API, relative to <see cref="DefaultPrefix"/>.</summary>
public static class IdentityRoutes
{
    /// <summary>Default prefix of every identity route.</summary>
    public const string DefaultPrefix = "/api/identity";

    /// <summary>GET: <see cref="IdentityFeatures"/>.</summary>
    public const string Features = "features";

    /// <summary>POST <see cref="RegisterRequest"/>.</summary>
    public const string Register = "register";

    /// <summary>POST <see cref="LoginRequest"/>, answers <see cref="LoginResult"/> and sets the session cookie.</summary>
    public const string Login = "login";

    /// <summary>POST <see cref="TwoFactorLoginRequest"/>, answers <see cref="LoginResult"/> and sets the session cookie.</summary>
    public const string LoginTwoFactor = "login/two-factor";

    /// <summary>Path segment of the session cookie: the cookie is only sent to the routes below it.</summary>
    public const string Session = "session";

    /// <summary>
    /// POST, no body: rotates the session cookie and answers <see cref="AccessTokenResponse"/>. A token rotated moments ago (reuse grace)
    /// gets a new access token for the same session; after a lost response it also gets a new cookie, while a request that ran at the
    /// same moment as the rotation leaves the cookie as it is. Without a session cookie (an anonymous visitor) the answer is 204 with no
    /// body and no cookie; a cookie the server does not accept answers 401 <see cref="IdentityErrorCodes.SessionExpired"/> and clears it.
    /// </summary>
    public const string Refresh = "session/refresh";

    /// <summary>POST, no body: closes the session of the cookie.</summary>
    public const string Logout = "session/logout";

    /// <summary>GET <see cref="UserProfile"/>; PUT <see cref="UpdateProfileRequest"/>.</summary>
    public const string Me = "me";

    /// <summary>POST <see cref="ChangePasswordRequest"/>.</summary>
    public const string ChangePassword = "me/password";

    /// <summary>POST <see cref="ForgotPasswordRequest"/>.</summary>
    public const string ForgotPassword = "password/forgot";

    /// <summary>POST <see cref="ResetPasswordRequest"/>.</summary>
    public const string ResetPassword = "password/reset";

    /// <summary>POST <see cref="ConfirmEmailRequest"/>.</summary>
    public const string ConfirmEmail = "email/confirm";

    /// <summary>POST <see cref="ResendConfirmationRequest"/>.</summary>
    public const string ResendConfirmation = "email/resend";

    /// <summary>POST, no body: answers <see cref="TwoFactorSetupResponse"/>.</summary>
    public const string TwoFactorSetup = "me/two-factor/setup";

    /// <summary>POST <see cref="TwoFactorEnableRequest"/>, answers <see cref="RecoveryCodesResponse"/>.</summary>
    public const string TwoFactorEnable = "me/two-factor/enable";

    /// <summary>POST <see cref="TwoFactorDisableRequest"/>.</summary>
    public const string TwoFactorDisable = "me/two-factor/disable";

    /// <summary>GET, administrators: <see cref="PagedResult{T}"/> of <see cref="UserSummary"/> (query skip, take, search).</summary>
    public const string Users = "admin/users";

    /// <summary>GET, signed-in user: organizations the user belongs to; POST <see cref="CreateOrganizationRequest"/>.</summary>
    public const string Organizations = "organizations";

    /// <summary>GET, administrators: roles; POST <see cref="SaveRoleRequest"/>.</summary>
    public const string Roles = "admin/roles";

    /// <summary>POST <see cref="AssignRoleRequest"/>; DELETE with the same body removes it.</summary>
    public const string RoleAssignments = "admin/role-assignments";

    /// <summary>POST <see cref="ResourcePermissionGrant"/>; DELETE with the same body removes it; GET with the query userId lists the grants of a user.</summary>
    public const string ResourcePermissions = "admin/resource-permissions";

    /// <summary>GET, administrators: declared permission keys, to build a role editor.</summary>
    public const string Permissions = "admin/permissions";

    /// <summary>POST, administrators, no body: disables the account and closes its sessions.</summary>
    public const string UserDisable = "admin/users/{userId}/disable";

    /// <summary>POST, administrators, no body: enables the account again.</summary>
    public const string UserEnable = "admin/users/{userId}/enable";

    /// <summary>POST, administrators, no body: sends a password reset link to the user.</summary>
    public const string UserPasswordReset = "admin/users/{userId}/password-reset";

    /// <summary>POST, administrators, no body: makes the user an administrator; DELETE removes the flag (never one's own).</summary>
    public const string UserAdministrator = "admin/users/{userId}/administrator";

    /// <summary>
    /// DELETE, administrators, no body: turns the user's authenticator off, deletes the secret and the recovery codes, and closes the
    /// user's sessions (never one's own: that goes through <see cref="TwoFactorDisable"/> with the password).
    /// </summary>
    public const string UserTwoFactor = "admin/users/{userId}/two-factor";

    /// <summary>PUT <see cref="SaveRoleRequest"/>, administrators: changes a role; DELETE removes it.</summary>
    public const string Role = "admin/roles/{roleId}";

    /// <summary>GET, members: <see cref="OrganizationMemberSummary"/> list; POST <see cref="AddOrganizationMemberRequest"/>, organization managers.</summary>
    public const string OrganizationMembers = "organizations/{organizationId}/members";

    /// <summary>DELETE, organization managers: removes a member and the roles held in the organization.</summary>
    public const string OrganizationMember = "organizations/{organizationId}/members/{userId}";

    /// <summary>
    /// POST <see cref="StartImpersonationRequest"/>, administrators and organization managers: views the application as another user from
    /// the caller's session, answers <see cref="ImpersonationResponse"/>. Refused while already viewing as someone.
    /// </summary>
    public const string Impersonation = "impersonation";

    /// <summary>POST, no body, while viewing as another user: ends the impersonation and answers the actor's own <see cref="AccessTokenResponse"/>.</summary>
    public const string ImpersonationStop = "impersonation/stop";

    /// <summary>
    /// GET, audit trail: <see cref="PagedResult{T}"/> of <see cref="ImpersonationRecord"/>, newest first (query organizationId, skip, take).
    /// An administrator sees every record; an organization manager names the organization and sees its records only.
    /// </summary>
    public const string Impersonations = "impersonations";

    /// <summary>Request header that names the organization a request works in.</summary>
    public const string OrganizationHeader = "X-Organization-Id";

    /// <summary>Request header the session routes require, so a cross-site form cannot call them.</summary>
    public const string SessionGuardHeader = "X-Identity-Session";
}
