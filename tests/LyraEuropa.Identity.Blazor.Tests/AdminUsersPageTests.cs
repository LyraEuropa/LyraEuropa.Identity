using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class AdminUsersPageTests : BunitContext
{
    private static readonly UserSummary Ada =
        new(Guid.NewGuid(), "ada@example.test", "Ada", EmailConfirmed: false, IsDisabled: true, IsAdministrator: true, TwoFactorEnabled: true, Created, null);

    [Fact]
    public void Each_user_shows_every_part_of_its_state()
    {
        Serve(HttpStatusCode.NoContent);
        var page = Render<AdminUsers>();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        var states = page.FindAll("tbody tr").Select(row => row.Children[2].TextContent).ToList();

        Assert.Equal("Disabled, administrator, address not confirmed, authenticator on", states[0]);
        Assert.Equal("Active", states[1]);
    }

    [Fact]
    public void Giving_a_role_sends_the_assignment_and_says_so()
    {
        var server = Serve(HttpStatusCode.NoContent);
        var page = OpenRolesOfBob();

        page.FindAll("button").Single(button => button.TextContent == "Give the role").Click();

        page.WaitForAssertion(() => Assert.Equal("Role given to bob@example.test.", page.Find("[role=status]").TextContent));
        var sent = Assert.Single(server.Requests, request => request.Path.EndsWith("/admin/role-assignments", StringComparison.Ordinal));
        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Contains(Bob.Id.ToString(), sent.Body, StringComparison.Ordinal);
        Assert.Contains(Reader.Id.ToString(), sent.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void Taking_a_role_away_that_the_server_refuses_shows_the_reason_and_no_status()
    {
        var server = Serve(HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        var page = OpenRolesOfBob();

        page.FindAll("button").Single(button => button.TextContent == "Take the role away").Click();

        AssertAlert(page, "An organization keeps at least one owner.");
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Equal(HttpMethod.Delete, Assert.Single(server.Requests, request => request.Path.EndsWith("/admin/role-assignments", StringComparison.Ordinal)).Method);
    }

    private IRenderedComponent<AdminUsers> OpenRolesOfBob()
    {
        var page = Render<AdminUsers>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        page.FindAll("tbody tr")[1].QuerySelectorAll("button").Single(button => button.TextContent == "Roles").Click();
        page.WaitForElement("#oe-identity-user-role").Change(Reader.Id.ToString());
        return page;
    }

    private FakeIdentityServer Serve(HttpStatusCode assignment, string? errorCode = null)
    {
        var token = TestTokens.For("admin", "Admin", "admin@example.test");
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/identity/session/refresh" => FakeIdentityServer.Json(new AccessTokenResponse(token, DateTimeOffset.UtcNow.AddMinutes(15))),
            "/api/identity/admin/users" => FakeIdentityServer.Json(new PagedResult<UserSummary>([Ada, Bob], 2)),
            "/api/identity/admin/roles" => FakeIdentityServer.Json(new List<RoleSummary> { Reader }),
            "/api/identity/admin/role-assignments" => errorCode is null ? new HttpResponseMessage(assignment) : FakeIdentityServer.Problem(assignment, errorCode),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        }));
        PageServer.Attach(this, server);
        return server;
    }
}
