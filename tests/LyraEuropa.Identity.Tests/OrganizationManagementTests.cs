namespace LyraEuropa.Identity.Tests;

public sealed class OrganizationManagementTests
{
    [Fact]
    public async Task Organization_endpoints_answer_feature_disabled_when_organizations_are_off()
    {
        await using var host = await StartAsync();
        var user = await host.SignInAsync("off@example.test");

        var response = await host.GetAsync(IdentityRoutes.Organizations, user.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
    }

    [Fact]
    public async Task The_creator_becomes_a_member_with_the_owner_role()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("owner@example.test");

        var created = await host.CreateOrganizationAsync(owner, "Acme Été Corp");
        var mine = await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, owner.AccessToken));
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, owner.AccessToken));

        Assert.Equal("acme-ete-corp", created.Slug);
        var membership = Assert.Single(mine);
        Assert.Equal(created.Id, membership.OrganizationId);
        Assert.Equal(["Owner"], membership.Roles);
        var fromProfile = Assert.Single(me.Organizations);
        Assert.Equal((membership.OrganizationId, membership.Slug), (fromProfile.OrganizationId, fromProfile.Slug));
        Assert.Equal(membership.Roles, fromProfile.Roles);
    }

    [Fact]
    public async Task Two_organizations_with_the_same_name_get_distinct_slugs()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("slugs@example.test");

        var first = await host.CreateOrganizationAsync(owner, "Same");
        var second = await host.CreateOrganizationAsync(owner, "Same");

        Assert.Equal("same", first.Slug);
        Assert.Equal("same-2", second.Slug);
    }

    [Fact]
    public async Task The_owner_adds_lists_and_removes_members_while_a_plain_member_cannot_manage()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var carol = await host.SignInAsync("carol@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var members = AdminActions.Members(organization.Id);

        var added = await host.PostAsync(members, new AddOrganizationMemberRequest("BOB@example.test", []), owner.AccessToken);
        var bobAdds = await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", []), bob.AccessToken);
        var bobLists = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, bob.AccessToken));
        var carolLists = await host.GetAsync(members, carol.AccessToken);
        var unknown = await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), owner.AccessToken);
        var afterUnknown = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));
        var removed = await host.SendAsync(HttpMethod.Delete, $"{members}/{bob.UserId}", null, owner.AccessToken);
        var bobAfter = await host.GetAsync(members, bob.AccessToken, organization.Id);

        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        await AssertProblemAsync(bobAdds, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal([bob.UserId, owner.UserId], bobLists.Select(member => member.UserId));
        Assert.Equal(["bob@example.test", "owner@example.test"], bobLists.Select(member => member.Email));
        await AssertProblemAsync(carolLists, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.NoContent, unknown.StatusCode);
        Assert.Equal(bobLists.Select(member => member.UserId), afterUnknown.Select(member => member.UserId));
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        await AssertProblemAsync(bobAfter, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task A_member_added_with_roles_holds_them_in_that_organization_only()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ProjectRead);
        await GiveOwnerRoleAsync(host, admin, IdentityPermissions.ManageOrganization, TestAppEndpoints.ProjectRead);

        Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(
            AdminActions.Members(organization.Id), new AddOrganizationMemberRequest("bob@example.test", [reader.Id]), owner.AccessToken)).StatusCode);
        var added = Assert.Single(
            await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organization.Id), owner.AccessToken)),
            member => member.UserId == bob.UserId);

        Assert.Equal(["Reader"], added.Roles);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/app/org-projects", bob.AccessToken, organization.Id)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/org-projects", bob.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task Only_administrators_create_organizations_when_creation_is_restricted()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.Organizations.AnyUserCanCreate = false;
            },
        });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.SignInAsync("user@example.test");

        var refused = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Mine"), user.AccessToken);
        var accepted = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Official"), admin.AccessToken);

        await AssertProblemAsync(refused, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
    }

    [Fact]
    public async Task The_owner_role_cannot_be_deleted()
    {
        await using var host = await StartAsync(Roles());
        var admin = await host.SignInAdministratorAsync();
        var owner = Assert.Single(await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken)));

        var response = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.Role.Replace("{roleId}", owner.Id.ToString(), StringComparison.Ordinal), null, admin.AccessToken);

        Assert.Equal([IdentityPermissions.ManageOrganization], owner.Permissions);
        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task In_none_mode_only_the_owner_manages_members()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true });
        var (owner, bob, organization) = await host.SetUpTeamWithoutAdministratorAsync();
        await host.SignInAsync("carol@example.test");
        var members = AdminActions.Members(organization.Id);

        var ownerAdds = await host.PostAsync(members, new AddOrganizationMemberRequest("bob@example.test", []), owner.AccessToken);
        var bobAdds = await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", []), bob.AccessToken);
        var bobRemovesOwner = await host.SendAsync(HttpMethod.Delete, $"{members}/{owner.UserId}", null, bob.AccessToken);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));
        var ownerRemoves = await host.SendAsync(HttpMethod.Delete, $"{members}/{bob.UserId}", null, owner.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, ownerAdds.StatusCode);
        await AssertProblemAsync(bobAdds, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(bobRemovesOwner, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(["bob@example.test", "owner@example.test"], listed.Select(member => member.Email));
        Assert.Equal(HttpStatusCode.NoContent, ownerRemoves.StatusCode);
    }

    [Fact]
    public async Task The_creator_of_an_organization_cannot_give_itself_roles_beyond_its_own_permissions()
    {
        await using var host = await StartAsync(Roles());
        var admin = await host.SignInAdministratorAsync();
        var mallory = await host.SignInAsync("mallory@example.test");
        var everything = await host.CreateRoleAsync(admin, "Everything", TestAppEndpoints.ProjectRead, TestAppEndpoints.ReportRead);
        var organization = await host.CreateOrganizationAsync(mallory, "Mine");
        var ownerRole = await OwnerRoleAsync(host, admin);

        var escalation = await host.PostAsync(
            AdminActions.Members(organization.Id), new AddOrganizationMemberRequest("mallory@example.test", [ownerRole.Id, everything.Id]), mallory.AccessToken);
        var projects = await host.GetAsync("/app/org-projects", mallory.AccessToken, organization.Id);
        var mine = Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, mallory.AccessToken)));

        await AssertProblemAsync(escalation, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.Forbidden, projects.StatusCode);
        Assert.Equal(["Owner"], mine.Roles);
    }

    [Fact]
    public async Task A_manager_who_is_not_owner_can_neither_make_an_owner_nor_touch_one()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        await host.SignInAsync("carol@example.test");
        var members = AdminActions.Members(organization.Id);
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        var ownerRole = await OwnerRoleAsync(host, admin);
        var madeManager = await host.PostAsync(members, new AddOrganizationMemberRequest("bob@example.test", [manager.Id]), owner.AccessToken);

        var addsCarol = await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", [manager.Id]), bob.AccessToken);
        var makesOwner = await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", [ownerRole.Id]), bob.AccessToken);
        var demotesOwner = await host.PostAsync(members, new AddOrganizationMemberRequest("owner@example.test", []), bob.AccessToken);
        var removesOwner = await host.SendAsync(HttpMethod.Delete, $"{members}/{owner.UserId}", null, bob.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, madeManager.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, addsCarol.StatusCode);
        await AssertProblemAsync(makesOwner, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(demotesOwner, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(removesOwner, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task The_last_owner_can_be_neither_removed_nor_demoted_even_by_an_administrator()
    {
        await using var host = await StartAsync(Roles());
        var admin = await host.SignInAdministratorAsync();
        var owner = await host.SignInAsync("owner@example.test");
        await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var members = AdminActions.Members(organization.Id);
        var ownerRole = await OwnerRoleAsync(host, admin);

        var leaves = await host.SendAsync(HttpMethod.Delete, $"{members}/{owner.UserId}", null, owner.AccessToken);
        var demotes = await host.PostAsync(members, new AddOrganizationMemberRequest("owner@example.test", []), owner.AccessToken);
        var adminRemoves = await host.SendAsync(HttpMethod.Delete, $"{members}/{owner.UserId}", null, admin.AccessToken);
        var secondOwner = await host.PostAsync(members, new AddOrganizationMemberRequest("bob@example.test", [ownerRole.Id]), owner.AccessToken);
        var leavesNow = await host.SendAsync(HttpMethod.Delete, $"{members}/{owner.UserId}", null, owner.AccessToken);

        await AssertProblemAsync(leaves, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        await AssertProblemAsync(demotes, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        await AssertProblemAsync(adminRemoves, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        Assert.Equal(HttpStatusCode.NoContent, secondOwner.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, leavesNow.StatusCode);
    }

    [Fact]
    public async Task An_administrator_cannot_take_the_owner_role_from_the_last_owner_through_the_role_assignments()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        var ownerRole = await OwnerRoleAsync(host, admin);

        var lastOwner = await host.SendAsync(
            HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(owner.UserId, ownerRole.Id, organization.Id), admin.AccessToken);
        var secondOwner = await host.PostAsync(
            AdminActions.Members(organization.Id), new AddOrganizationMemberRequest("bob@example.test", [ownerRole.Id]), owner.AccessToken);
        var notLastAnyMore = await host.SendAsync(
            HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(owner.UserId, ownerRole.Id, organization.Id), admin.AccessToken);
        var bobIsLast = await host.SendAsync(
            HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(bob.UserId, ownerRole.Id, organization.Id), admin.AccessToken);

        await AssertProblemAsync(lastOwner, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
        Assert.Equal(HttpStatusCode.NoContent, secondOwner.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, notLastAnyMore.StatusCode);
        await AssertProblemAsync(bobIsLast, HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
    }

    [Fact]
    public async Task With_required_confirmation_an_unconfirmed_account_is_answered_as_an_unknown_address_and_does_not_join()
    {
        await using var host = await StartAsync(Roles(withRequiredConfirmation: true));
        var owner = await host.ConfirmedSignInAsync("owner@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var members = AdminActions.Members(organization.Id);
        await host.RegisterAsync("unproved@example.test");

        var unknown = await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), owner.AccessToken);
        var unconfirmed = await host.PostAsync(members, new AddOrganizationMemberRequest("unproved@example.test", []), owner.AccessToken);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));
        var confirmed = await host.PostAsync(
            IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", "unproved@example.test").Token, Password));
        var afterConfirmation = await host.PostAsync(members, new AddOrganizationMemberRequest("unproved@example.test", []), owner.AccessToken);

        var listedAfterConfirmation = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));

        Assert.Equal((HttpStatusCode.NoContent, HttpStatusCode.NoContent), (unknown.StatusCode, unconfirmed.StatusCode));
        Assert.Equal(["owner@example.test"], listed.Select(member => member.Email));
        Assert.Equal(HttpStatusCode.NoContent, confirmed.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, afterConfirmation.StatusCode);
        Assert.Equal(["owner@example.test", "unproved@example.test"], listedAfterConfirmation.Select(member => member.Email));
    }

    [Fact]
    public async Task Without_required_confirmation_an_unconfirmed_account_can_be_added()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.AuthorizationMode = IdentityAuthorizationMode.Roles;
                options.Email.ConfirmationMode = EmailConfirmationMode.Optional;
            },
        });
        var owner = await host.SignInAsync("owner@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var unconfirmed = await host.RegisterAsync("unproved@example.test");

        var added = await host.PostAsync(AdminActions.Members(organization.Id), new AddOrganizationMemberRequest("unproved@example.test", []), owner.AccessToken);

        Assert.False(unconfirmed.EmailConfirmed);
        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        Assert.Contains(
            unconfirmed.Id,
            (await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organization.Id), owner.AccessToken))).Select(member => member.UserId));
    }

    // The loser of a race between the owners themselves is refused as last owner when it still manages (each leaves), and as forbidden
    // when the winner already took its owner role away (they remove or demote each other).
    [Theory]
    [InlineData("each leaves", IdentityErrorCodes.LastOwner)]
    [InlineData("remove each other", IdentityErrorCodes.Forbidden)]
    [InlineData("demote each other", IdentityErrorCodes.Forbidden)]
    [InlineData("administrator unassigns both", IdentityErrorCodes.LastOwner)]
    public async Task Two_owners_changed_at_the_same_moment_leave_exactly_one_owner(string race, string loserCode)
    {
        await using var host = await StartAsync(new HostSettings
        {
            ConnectionPerContext = true,
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.AuthorizationMode = IdentityAuthorizationMode.Roles;
            },
        });
        var admin = await host.SignInAdministratorAsync();
        var alice = await host.SignInAsync("alice@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var ownerRole = await OwnerRoleAsync(host, admin);

        // Several rounds, each on a new organization: one round may serialize by chance, many rounds do not.
        for (var round = 0; round < 12; round++)
        {
            var organization = await host.CreateOrganizationAsync(alice, $"Team {round}");
            var members = AdminActions.Members(organization.Id);
            Assert.Equal(HttpStatusCode.NoContent, (await host.PostAsync(members, new AddOrganizationMemberRequest("bob@example.test", [ownerRole.Id]), alice.AccessToken)).StatusCode);

            var answers = await Task.WhenAll(
                Task.Run(() => ChangeOwnerAsync(host, race, admin, alice, bob, organization.Id, ownerRole.Id)),
                Task.Run(() => ChangeOwnerAsync(host, race, admin, bob, alice, organization.Id, ownerRole.Id)));
            var owners = await host.WithDbAsync(db => db.Set<Data.LyraUserRole>().AsNoTracking()
                .Where(assignment => assignment.OrganizationId == organization.Id && assignment.RoleId == ownerRole.Id)
                .CountAsync(TestContext.Current.CancellationToken));

            Assert.Equal(1, owners);
            Assert.Single(answers, answer => answer.IsSuccessStatusCode);
            var loserStatus = loserCode == IdentityErrorCodes.LastOwner ? HttpStatusCode.Conflict : HttpStatusCode.Forbidden;
            await AssertProblemAsync(answers.Single(answer => !answer.IsSuccessStatusCode), loserStatus, loserCode);
        }
    }

    // The actor takes the owner role away from the target (or from itself when each leaves), in the way the race names.
    private static Task<HttpResponseMessage> ChangeOwnerAsync(
        IdentityTestHost host, string race, TestSession admin, TestSession actor, TestSession target, Guid organizationId, Guid ownerRoleId)
    {
        var members = AdminActions.Members(organizationId);
        return race switch
        {
            "each leaves" => host.SendAsync(HttpMethod.Delete, $"{members}/{actor.UserId}", null, actor.AccessToken),
            "remove each other" => host.SendAsync(HttpMethod.Delete, $"{members}/{target.UserId}", null, actor.AccessToken),
            "demote each other" => host.PostAsync(members, new AddOrganizationMemberRequest(target.Email, []), actor.AccessToken),
            _ => host.SendAsync(HttpMethod.Delete, IdentityRoutes.RoleAssignments, new AssignRoleRequest(target.UserId, ownerRoleId, organizationId), admin.AccessToken),
        };
    }

    private static async Task<RoleSummary> OwnerRoleAsync(IdentityTestHost host, TestSession admin) =>
        (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Single(role => role.Name == "Owner");

    private static async Task GiveOwnerRoleAsync(IdentityTestHost host, TestSession admin, params string[] permissions)
    {
        var owner = await OwnerRoleAsync(host, admin);
        var route = IdentityRoutes.Role.Replace("{roleId}", owner.Id.ToString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await host.SendAsync(HttpMethod.Put, route, new SaveRoleRequest(owner.Name, permissions), admin.AccessToken)).StatusCode);
    }

    private static HostSettings Roles(bool withRequiredConfirmation = false) => new()
    {
        WithEmailSender = withRequiredConfirmation,
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };
}
