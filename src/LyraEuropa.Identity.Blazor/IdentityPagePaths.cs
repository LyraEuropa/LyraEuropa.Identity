namespace LyraEuropa.Identity.Blazor;

/// <summary>Paths of the account pages shipped by this package.</summary>
public static class IdentityPagePaths
{
    /// <summary>Sign-in page.</summary>
    public const string Login = "/account/login";

    /// <summary>Account creation page.</summary>
    public const string Register = "/account/register";

    /// <summary>Page that asks for a password reset link.</summary>
    public const string ForgotPassword = "/account/forgot-password";

    /// <summary>Page opened from the reset link; the server's default link points here.</summary>
    public const string ResetPassword = "/account/reset-password";

    /// <summary>Page opened from the confirmation link; the server's default link points here.</summary>
    public const string ConfirmEmail = "/account/confirm-email";

    /// <summary>Profile, password and authenticator page of the signed-in user.</summary>
    public const string Profile = "/account/profile";

    /// <summary>Organizations of the signed-in user.</summary>
    public const string Organizations = "/account/organizations";

    /// <summary>User administration page.</summary>
    public const string AdminUsers = "/admin/users";

    /// <summary>Role administration page.</summary>
    public const string AdminRoles = "/admin/roles";

    /// <summary>Audit trail of impersonations, for administrators.</summary>
    public const string AdminImpersonations = "/admin/impersonations";
}
