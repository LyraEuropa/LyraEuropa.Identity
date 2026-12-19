namespace LyraEuropa.Identity.Tests;

/// <summary>Refusals of the role and role assignment administration, and the stored state they leave untouched.</summary>
public sealed class RoleAdministrationTests
{
    [Theory]
    [InlineData("null")]
    [InlineData("""{"name":"   ","permissions":[]}""")]
    [InlineData("""{"name":"LONG","permissions":[]}""")]
    public async Task Creating_a_role_without_a_valid_name_is_refused_and_stores_nothing(string json)
    {
        await using var host = await StartAsync(RolesMode());
        var admin = await host.SignInAdministratorAsync();
        var before = await ListRolesAsync(host, admin);

        var response = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.Roles, json.Replace("LONG", new string('r', 101), StringComparison.Ordinal), admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(before.Select(role => role.Name), (await ListRolesAsync(host, admin)).Select(role => role.Name));
    }

    [Fact]
    public async Task A_role_saved_without_a_permission_list_holds_no_permission()
    {
        await using var host = await StartAsync(RolesMode());
        var admin = await host.SignInAdministratorAsync();

        var created = await ReadAsync<RoleSummary>(await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.Roles, """{"name":"  Empty  ","permissions":null}""", admin.AccessToken));
        var updated = await ReadAsync<RoleSummary>(await host.SendJsonAsync(HttpMethod.Put, RoleRoute(created.Id), """{"name":"Still empty"}""", admin.AccessToken));

        Assert.Equal("Empty", created.Name);
        Assert.Empty(created.Permissions);
        var stored = (await ListRolesAsync(host, admin)).Single(role => role.Id == created.Id);
        Assert.Equal(("Still empty", 0), (stored.Name, stored.Permissions.Count));
        Assert.Equal(updated.Name, stored.Name);
    }

    [Fact]
    public async Task Changing_or_deleting_an_unknown_role_answers_not_found()
    {
        await using var host = await StartAsync(RolesMode());
        var admin = await host.SignInAdministratorAsync();
        var unknown = RoleRoute(Guid.NewGuid());

        var updated = await host.SendAsync(HttpMethod.Put, unknown, new SaveRoleRequest("Ghost", []), admin.AccessToken);
        var deleted = await host.SendAsync(HttpMethod.Delete, unknown, null, admin.AccessToken);

        await AssertProblemAsync(updated, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(deleted, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.DoesNotContain(await ListRolesAsync(host, admin), role => role.Name == "Ghost");
    }

    [Fact]
    public async Task An_invalid_change_of_a_role_is_refused_and_keeps_its_name_and_permissions()
    {
        await using var host = await StartAsync(RolesMode());
        var admin = await host.SignInAdministratorAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);

        var blank = await host.SendAsync(HttpMethod.Put, RoleRoute(reader.Id), new SaveRoleRequest(" ", []), admin.AccessToken);

        await AssertProblemAsync(blank, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        var stored = (await ListRolesAsync(host, admin)).Single(role => role.Id == reader.Id);
        Assert.Equal("Reader", stored.Name);
        Assert.Equal([TestAppEndpoints.ProjectRead], stored.Permissions);
    }

    [Fact]
    public async Task An_assignment_without_a_body_is_refused_for_both_assigning_and_removing()
    {
        await using var host = await StartAsync(RolesMode());
        var admin = await host.SignInAdministratorAsync();

        var assigned = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.RoleAssignments, "null", admin.AccessToken);
        var removed = await host.SendJsonAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, "null", admin.AccessToken);

        await AssertProblemAsync(assigned, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(removed, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task Assigning_to_an_unknown_user_or_an_unknown_role_answers_not_found_and_grants_nothing()
    {
        await using var host = await StartAsync(RolesMode());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);

        var unknownUser = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(Guid.NewGuid(), reader.Id, null), admin.AccessToken);
        var unknownRole = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(bob.UserId, Guid.NewGuid(), null), admin.AccessToken);

        await AssertProblemAsync(unknownUser, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(unknownRole, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p1", bob.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_assignment_in_an_organization_is_refused_while_organizations_are_off()
    {
        await using var host = await StartAsync(RolesMode());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);

        var response = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(bob.UserId, reader.Id, Guid.NewGuid()), admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p1", bob.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_assignment_in_an_organization_needs_the_user_to_be_a_member_of_it()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.AuthorizationMode = IdentityAuthorizationMode.Roles;
            },
        });
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);

        var outsider = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(bob.UserId, reader.Id, organization.Id), admin.AccessToken);
        var member = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(owner.UserId, reader.Id, organization.Id), admin.AccessToken);

        await AssertProblemAsync(outsider, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(HttpStatusCode.NoContent, member.StatusCode);
        var roles = (await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organization.Id), owner.AccessToken)))
            .Single(summary => summary.UserId == owner.UserId).Roles;
        Assert.Contains("Reader", roles);
    }

    private static HostSettings RolesMode() => new() { Identity = options => options.AuthorizationMode = IdentityAuthorizationMode.Roles };

    private static string RoleRoute(Guid roleId) => IdentityRoutes.Role.Replace("{roleId}", roleId.ToString(), StringComparison.Ordinal);

    private static async Task<List<RoleSummary>> ListRolesAsync(IdentityTestHost host, TestSession admin) =>
        await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));
}
