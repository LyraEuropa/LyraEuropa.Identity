using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>Which error the roles page shows when only one of its two lists is refused.</summary>
public sealed class AdminRolesErrorTests : BunitContext
{
    [Fact]
    public void A_refused_permission_list_is_shown_when_the_roles_load()
    {
        Serve(rolesError: null, permissionsError: IdentityErrorCodes.Forbidden);
        var page = Render<AdminRoles>();

        AssertAlert(page, "You do not have access to this action.");
        Assert.Equal("Reader", page.Find("tbody td").TextContent);
        Assert.Empty(page.FindAll("fieldset"));
    }

    [Fact]
    public void A_refused_role_list_is_shown_when_the_permissions_load()
    {
        Serve(rolesError: IdentityErrorCodes.FeatureDisabled, permissionsError: null);
        var page = Render<AdminRoles>();

        AssertAlert(page, "This feature is turned off.");
        Assert.Empty(page.FindAll("table"));
        Assert.Equal("notes.read", page.Find("fieldset label").TextContent.Trim());
    }

    private void Serve(string? rolesError, string? permissionsError)
    {
        var token = TestTokens.For("admin", "Admin", "admin@example.test", administrator: true);
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/identity/session/refresh" => FakeIdentityServer.Json(new AccessTokenResponse(token, DateTimeOffset.UtcNow.AddMinutes(15))),
            "/api/identity/admin/roles" when rolesError is not null => FakeIdentityServer.Problem(HttpStatusCode.NotFound, rolesError),
            "/api/identity/admin/roles" => FakeIdentityServer.Json(new List<RoleSummary> { Reader }),
            "/api/identity/admin/permissions" when permissionsError is not null => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, permissionsError),
            "/api/identity/admin/permissions" => FakeIdentityServer.Json(new List<string> { "notes.read" }),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        }));
        PageServer.Attach(this, server);
    }
}
