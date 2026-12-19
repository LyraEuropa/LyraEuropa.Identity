namespace LyraEuropa.Identity.Tests;

public sealed class AuthorizationModeTests
{
    private const string Reports = "/app/reports";

    [Fact]
    public async Task None_mode_lets_any_signed_in_user_in_but_not_anonymous_requests()
    {
        await using var host = await StartAsync();
        var user = await host.SignInAsync("anyone@example.test");

        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(Reports, user.AccessToken)).StatusCode);
        await AssertProblemAsync(await host.GetAsync(Reports), HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task Roles_mode_grants_exactly_the_permissions_of_the_assigned_roles_with_immediate_effect()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("reader@example.test");
        var role = await host.CreateRoleAsync(admin, "Reporter", TestAppEndpoints.ReportRead);

        var before = await host.GetAsync(Reports, user.AccessToken);
        await host.AssignAsync(admin, user.UserId, role.Id);
        var assigned = await host.GetAsync(Reports, user.AccessToken);
        var otherPermission = await host.GetAsync("/app/org-projects", user.AccessToken);
        await host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(user.UserId, role.Id, null), admin.AccessToken);
        var removed = await host.GetAsync(Reports, user.AccessToken);

        await AssertProblemAsync(before, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.OK, assigned.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, otherPermission.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, removed.StatusCode);
    }

    [Fact]
    public async Task An_administrator_holds_every_permission()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();

        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(Reports, admin.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task A_role_with_an_undeclared_permission_is_refused()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();

        var response = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("Hacker", ["secret.everything"]), admin.AccessToken);
        var roles = await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Empty(roles);
    }

    [Fact]
    public async Task Roles_are_listed_changed_and_deleted()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();
        var role = await host.CreateRoleAsync(admin, "Editor", TestAppEndpoints.ReportRead);
        var route = IdentityRoutes.Role.Replace("{roleId}", role.Id.ToString(), StringComparison.Ordinal);

        var updated = await ReadAsync<RoleSummary>(await host.SendAsync(
            HttpMethod.Put, route, new SaveRoleRequest("Chief editor", [TestAppEndpoints.ProjectRead, TestAppEndpoints.ReportRead]), admin.AccessToken));
        var duplicate = await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest("Chief editor", []), admin.AccessToken);
        var deleted = await host.SendAsync(HttpMethod.Delete, route, null, admin.AccessToken);
        var roles = await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken));

        Assert.Equal("Chief editor", updated.Name);
        Assert.Equal([TestAppEndpoints.ProjectRead, TestAppEndpoints.ReportRead], updated.Permissions);
        await AssertProblemAsync(duplicate, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Empty(roles);
    }

    [Fact]
    public async Task Declared_permissions_are_listed_to_administrators()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();

        var keys = await ReadAsync<List<string>>(await host.GetAsync(IdentityRoutes.Permissions, admin.AccessToken));

        Assert.Equal([IdentityPermissions.ManageOrganization, TestAppEndpoints.ProjectRead, TestAppEndpoints.ReportRead], keys);
    }

    [Fact]
    public async Task A_resource_grant_opens_exactly_that_resource_for_that_user()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.ResourcePermissions });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("granted@example.test");
        var other = await host.SignInAsync("other@example.test");
        var grant = new ResourcePermissionGrant(user.UserId, "project", "p1", TestAppEndpoints.ProjectRead);

        var granted = await host.PostAsync(IdentityRoutes.ResourcePermissions, grant, admin.AccessToken);
        var listed = await ReadAsync<List<ResourcePermissionGrant>>(await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={user.UserId}", admin.AccessToken));

        Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
        Assert.Equal(grant, Assert.Single(listed));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/app/projects/p1", user.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p2", user.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p1", other.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/org-projects", user.AccessToken)).StatusCode);

        await host.SendAsync(HttpMethod.Delete, IdentityRoutes.ResourcePermissions, grant, admin.AccessToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p1", user.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task In_resource_mode_a_role_permission_opens_every_resource_of_that_permission()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.ResourcePermissions });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("allprojects@example.test");
        var role = await host.CreateRoleAsync(admin, "Project reader", TestAppEndpoints.ProjectRead);
        await host.AssignAsync(admin, user.UserId, role.Id);

        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/app/projects/p1", user.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/app/projects/p2", user.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Granting_an_undeclared_permission_is_refused()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.ResourcePermissions });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("undeclared@example.test");

        var response = await host.PostAsync(IdentityRoutes.ResourcePermissions, new ResourcePermissionGrant(user.UserId, "project", "p1", "project.destroy"), admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p1", user.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task A_resource_of_another_organization_is_refused_even_with_the_permission_in_the_own_organization()
    {
        await using var host = await StartAsync(WithOrganizations(IdentityAuthorizationMode.Roles));
        var admin = await host.SignInAdministratorAsync();
        var alice = await host.SignInAsync("alice@example.test");
        var bea = await host.SignInAsync("bea@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var mine = await host.CreateOrganizationAsync(alice, "Mine");
        var theirs = await host.CreateOrganizationAsync(bea, "Theirs");
        await host.AddProjectAsync(mine.Id, "a1");
        await host.AddProjectAsync(theirs.Id, "b1");
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(AdminActions.Members(mine.Id), new AddOrganizationMemberRequest("bob@example.test", []), alice.AccessToken)).StatusCode);
        await host.AssignAsync(admin, bob.UserId, reader.Id, mine.Id);

        var own = await host.GetAsync("/app/org-projects/a1", bob.AccessToken, mine.Id);
        var foreign = await host.GetAsync("/app/org-projects/b1", bob.AccessToken, mine.Id);
        var foreignWithoutScope = await host.GetAsync("/app/org-projects/b1", bob.AccessToken);

        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, foreignWithoutScope.StatusCode);
    }

    [Fact]
    public async Task A_resource_grant_made_in_an_organization_counts_only_there_and_leaves_with_the_member()
    {
        await using var host = await StartAsync(WithOrganizations(IdentityAuthorizationMode.ResourcePermissions));
        var admin = await host.SignInAdministratorAsync();
        var alice = await host.SignInAsync("alice@example.test");
        var bea = await host.SignInAsync("bea@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var carol = await host.SignInAsync("carol@example.test");
        var mine = await host.CreateOrganizationAsync(alice, "Mine");
        var theirs = await host.CreateOrganizationAsync(bea, "Theirs");
        var addBob = new AddOrganizationMemberRequest("bob@example.test", []);
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(AdminActions.Members(mine.Id), addBob, alice.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(AdminActions.Members(theirs.Id), addBob, bea.AccessToken)).StatusCode);
        var grant = new ResourcePermissionGrant(bob.UserId, "project", "p1", TestAppEndpoints.ProjectRead);

        var granted = await host.SendAsync(HttpMethod.Post, IdentityRoutes.ResourcePermissions, grant, admin.AccessToken, organization: mine.Id);
        var outsider = await host.SendAsync(HttpMethod.Post, IdentityRoutes.ResourcePermissions, grant with { UserId = carol.UserId }, admin.AccessToken, organization: mine.Id);
        var listedThere = await ReadAsync<List<ResourcePermissionGrant>>(await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={bob.UserId}", admin.AccessToken, mine.Id));
        var listedWide = await ReadAsync<List<ResourcePermissionGrant>>(await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={bob.UserId}", admin.AccessToken));
        var inMine = await host.GetAsync("/app/projects/p1", bob.AccessToken, mine.Id);
        var inTheirs = await host.GetAsync("/app/projects/p1", bob.AccessToken, theirs.Id);
        var withoutScope = await host.GetAsync("/app/projects/p1", bob.AccessToken);
        var removed = await host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(mine.Id)}/{bob.UserId}", null, alice.AccessToken);
        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(AdminActions.Members(mine.Id), addBob, alice.AccessToken)).StatusCode);
        var afterRejoin = await host.GetAsync("/app/projects/p1", bob.AccessToken, mine.Id);
        var remaining = await host.WithDbAsync(db => Task.FromResult(db.Set<Data.LyraResourceGrant>().Count()));

        Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
        await AssertProblemAsync(outsider, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(grant, Assert.Single(listedThere));
        Assert.Empty(listedWide);
        Assert.Equal(HttpStatusCode.OK, inMine.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, inTheirs.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, withoutScope.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, afterRejoin.StatusCode);
        Assert.Equal(0, remaining);
    }

    [Fact]
    public async Task Resource_grants_are_unavailable_outside_the_resource_mode()
    {
        await using var host = await StartAsync(new HostSettings { Identity = o => o.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("rolesonly@example.test");

        var response = await host.PostAsync(IdentityRoutes.ResourcePermissions, new ResourcePermissionGrant(user.UserId, "project", "p1", TestAppEndpoints.ProjectRead), admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
    }

    private static HostSettings WithOrganizations(IdentityAuthorizationMode mode) => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = mode;
        },
    };
}
