namespace LyraEuropa.Identity.Tests;

public sealed class OrganizationIsolationTests
{
    private const string OrgProjects = "/app/org-projects";

    [Fact]
    public async Task Roles_mode_with_organizations_keeps_each_organization_apart()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var admin = await host.SignInAdministratorAsync();
        var (alice, bob, orgA, orgB) = await SetUpTwoOrganizationsAsync(host);
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        await host.AssignAsync(admin, alice.UserId, reader.Id, orgA.Id);

        var inA = await ReadAsync<List<string>>(await host.GetAsync(OrgProjects, alice.AccessToken, orgA.Id));
        var intoB = await host.GetAsync(OrgProjects, alice.AccessToken, orgB.Id);
        var noHeader = await host.GetAsync(OrgProjects, alice.AccessToken);
        var bobWithoutRole = await host.GetAsync(OrgProjects, bob.AccessToken, orgB.Id);
        var adminInB = await ReadAsync<List<string>>(await host.GetAsync(OrgProjects, admin.AccessToken, orgB.Id));

        Assert.Equal(["alpha-1"], inA);
        await AssertProblemAsync(intoB, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(noHeader, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(bobWithoutRole, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(["beta-1"], adminInB);
    }

    [Fact]
    public async Task A_role_held_in_one_organization_gives_nothing_in_another_the_user_also_belongs_to()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.Roles));
        var admin = await host.SignInAdministratorAsync();
        var alice = await host.SignInAsync("alice@example.test");
        var orgA = await host.CreateOrganizationAsync(alice, "Org A");
        var orgC = await host.CreateOrganizationAsync(alice, "Org C");
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        await host.AssignAsync(admin, alice.UserId, reader.Id, orgA.Id);

        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(OrgProjects, alice.AccessToken, orgA.Id)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync(OrgProjects, alice.AccessToken, orgC.Id)).StatusCode);
    }

    [Fact]
    public async Task None_mode_with_organizations_still_refuses_a_non_member()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.None));
        var (alice, bob, orgA, orgB) = await SetUpTwoOrganizationsAsync(host);

        var inA = await ReadAsync<List<string>>(await host.GetAsync(OrgProjects, alice.AccessToken, orgA.Id));
        var intoB = await host.GetAsync(OrgProjects, alice.AccessToken, orgB.Id);
        var current = await ReadAsync<string>(await host.GetAsync("/app/current-organization", alice.AccessToken, orgA.Id));
        var currentB = await host.GetAsync("/app/current-organization", alice.AccessToken, orgB.Id);

        Assert.Equal(["alpha-1"], inA);
        await AssertProblemAsync(intoB, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(orgA.Id.ToString(), current);
        await AssertProblemAsync(currentB, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task The_organization_check_also_guards_the_identity_endpoints()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.None));
        var alice = await host.SignInAsync("alice@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var orgB = await host.CreateOrganizationAsync(bob, "Org B");

        var response = await host.GetAsync(IdentityRoutes.Me, alice.AccessToken, orgB.Id);

        await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task A_malformed_organization_header_is_refused()
    {
        await using var host = await StartAsync(Organizations(IdentityAuthorizationMode.None));
        var alice = await host.SignInAsync("alice@example.test");
        var request = new HttpRequestMessage(HttpMethod.Get, "/app/current-organization");
        request.Headers.Authorization = new("Bearer", alice.AccessToken);
        request.Headers.Add(IdentityRoutes.OrganizationHeader, "not-a-guid");

        var response = await host.Client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task Without_organizations_the_header_is_ignored()
    {
        await using var host = await StartAsync();
        var alice = await host.SignInAsync("alice@example.test");

        var current = await ReadAsync<string>(await host.GetAsync("/app/current-organization", alice.AccessToken, Guid.NewGuid()));

        Assert.Equal("none", current);
    }

    /// <summary>Alice owns Org A with the project alpha-1, Bob owns Org B with the project beta-1.</summary>
    private static async Task<(TestSession Alice, TestSession Bob, OrganizationSummary OrgA, OrganizationSummary OrgB)> SetUpTwoOrganizationsAsync(IdentityTestHost host)
    {
        var alice = await host.SignInAsync("alice@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var orgA = await host.CreateOrganizationAsync(alice, "Org A");
        var orgB = await host.CreateOrganizationAsync(bob, "Org B");
        await host.AddProjectAsync(orgA.Id, "alpha-1");
        await host.AddProjectAsync(orgB.Id, "beta-1");
        return (alice, bob, orgA, orgB);
    }

    private static HostSettings Organizations(IdentityAuthorizationMode mode) => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = mode;
        },
    };
}
