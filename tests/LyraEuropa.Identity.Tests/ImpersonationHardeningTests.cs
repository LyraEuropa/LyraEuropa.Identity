using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Options;
using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The kill switch, the refusal that reveals nothing to an actor who may view as nobody, the organization changes refused while viewing
/// as someone, the remote address an organization manager does not see, and the flag that tells a client which organizations a user manages.
/// </summary>
public sealed class ImpersonationHardeningTests
{
    [Fact]
    public async Task Turning_impersonation_off_refuses_running_impersonation_tokens_and_the_next_renewal_ends_it_as_disabled()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);
        Assert.Equal(bob.UserId, (await host.WhoAmIAsync(started.AccessToken)).UserId);

        // The host turns the feature off (a configuration change and a restart, on the same database).
        host.App.Services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.Impersonation.Enabled = false;
        var refused = await host.GetAsync(WhoAmI, started.AccessToken);
        var stillRunning = (await host.SingleAuditRowAsync()).EndedAt;
        host.Time.Advance(TimeSpan.FromMinutes(1));
        var renewal = await host.RefreshAsync(admin.Cookie);
        var own = await ReadAsync<AccessTokenResponse>(renewal);
        var row = await host.SingleAuditRowAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Null(stillRunning);
        Assert.Equal(new WhoAmIAnswer(admin.UserId, null, null, false), await host.WhoAmIAsync(own.AccessToken));
        Assert.Equal((host.Time.GetUtcNow().UtcDateTime, ImpersonationEndReasons.Disabled), (row.EndedAt, row.EndReason));
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, started.AccessToken)).StatusCode);
        await AssertProblemAsync(await host.StartImpersonationAsync(admin with { AccessToken = own.AccessToken }, bob.UserId), HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
    }

    [Fact]
    public async Task An_actor_who_may_view_as_nobody_gets_the_same_refusal_whatever_it_names()
    {
        await using var host = await StartAsync(Settings());
        var (owner, bob, team) = await host.SetUpTeamWithoutAdministratorAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var carol = await host.SignInAsync("carol@example.test");

        // Bob is a member who manages nothing; carol belongs to no organization.
        foreach (var actor in new[] { bob, carol })
        {
            HttpResponseMessage[] answers =
            [
                await host.StartImpersonationAsync(actor, Guid.NewGuid()),
                await host.StartImpersonationAsync(actor, Guid.NewGuid(), team.Id),
                await host.StartImpersonationAsync(actor, owner.UserId, Guid.NewGuid()),
                await host.StartImpersonationAsync(actor, owner.UserId, team.Id),
                await host.StartImpersonationAsync(actor, Guid.Empty),
                await host.StartImpersonationAsync(actor, owner.UserId, reason: " "),
            ];

            foreach (var answer in answers)
            {
                await AssertProblemAsync(answer, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
            }
        }

        // A manager gets past this refusal: inside its organization it learns that nobody of that id is a member, elsewhere it is refused.
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, Guid.NewGuid(), team.Id), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, Guid.NewGuid()), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id, reason: " "), HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task A_self_created_manager_learns_nothing_about_accounts_outside_its_organization()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var disabled = await host.SignInAsync("disabled@example.test");
        await host.SetDisabledAsync(disabled.UserId);

        // Any user may create an organization by default: mallory creates one and manages it, without any other member.
        var mallory = await host.SignInAsync("mallory@example.test");
        var own = await host.CreateOrganizationAsync(mallory, "Own");
        Guid[] targets = [Guid.NewGuid(), admin.UserId, bob.UserId, owner.UserId, disabled.UserId];

        async Task<string[]> AnswersAsync(Guid? organizationId)
        {
            var answers = new List<string>();
            foreach (var target in targets)
            {
                var response = await host.StartImpersonationAsync(mallory, target, organizationId);
                answers.Add($"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}");
            }

            return [.. answers];
        }

        // In its own organization: an unknown id, an administrator, a user and a disabled account outside it all read as one non-member.
        var inOwn = await AnswersAsync(own.Id);
        Assert.Single(inOwn.Distinct(StringComparer.Ordinal));
        Assert.Equal("No such member.", await AssertProblemAsync(await host.StartImpersonationAsync(mallory, Guid.NewGuid(), own.Id), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound));

        // In an organization it does not manage, an unknown one, or none at all: one refusal, whoever is named.
        string[] elsewhere = [.. await AnswersAsync(team.Id), .. await AnswersAsync(Guid.NewGuid()), .. await AnswersAsync(null)];
        Assert.Single(elsewhere.Distinct(StringComparer.Ordinal));
        Assert.Equal("You may not do this.", await AssertProblemAsync(await host.StartImpersonationAsync(mallory, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task A_manager_gets_one_refusal_for_a_member_it_may_not_view_as_whatever_the_reason()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var other = await host.CreateOrganizationAsync(carol, "Other");
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        await host.AddMemberAsync(owner, team.Id, admin.Email);
        await host.AddMemberAsync(owner, team.Id, carol.Email);
        await host.SetDisabledAsync(bob.UserId);

        // An administrator, a disabled account and a member who also belongs to an organization the manager does not manage: the member
        // listing shows none of these facts to the manager, so the refusals do not either.
        HttpResponseMessage[] refused =
        [
            await host.StartImpersonationAsync(owner, admin.UserId, team.Id),
            await host.StartImpersonationAsync(owner, bob.UserId, team.Id),
            await host.StartImpersonationAsync(owner, carol.UserId, team.Id),
        ];

        foreach (var response in refused)
        {
            Assert.Equal("You may not do this.", await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        }

        // Its own account is the one it already knows.
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, owner.UserId, team.Id), HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);

        // An administrator keeps the precise answers.
        Assert.Equal("The account is disabled.", await AssertProblemAsync(await host.StartImpersonationAsync(admin, bob.UserId, team.Id), HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        Assert.Equal("No such organization.", await AssertProblemAsync(await host.StartImpersonationAsync(admin, carol.UserId, Guid.NewGuid()), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound));
        Assert.Equal("No such user.", await AssertProblemAsync(await host.StartImpersonationAsync(admin, Guid.NewGuid(), other.Id), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound));
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task Without_organizations_a_user_who_is_not_an_administrator_is_refused_before_any_lookup()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Impersonation.Enabled = true });
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();

        await AssertProblemAsync(await host.StartImpersonationAsync(bob, Guid.NewGuid()), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(admin, Guid.NewGuid()), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
    }

    [Fact]
    public async Task Organization_changes_are_refused_while_viewing_as_someone_else()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var ownerRole = await host.OwnerRoleIdAsync();

        // The administrator views as the owner, who manages the organization: every change it could make there is refused.
        var token = (await host.ImpersonateAsync(admin, owner.UserId)).AccessToken;
        HttpResponseMessage[] restricted =
        [
            await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Another"), token),
            await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(carol.Email, []), token),
            await host.PostAsync(AdminActions.Members(team.Id), new AddOrganizationMemberRequest(bob.Email, [ownerRole]), token),
            await host.SendAsync(HttpMethod.Delete, $"{AdminActions.Members(team.Id)}/{bob.UserId}", accessToken: token),
        ];

        foreach (var response in restricted)
        {
            await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.ImpersonationRestricted);
        }

        var members = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(team.Id), token));
        Assert.Equal(["bob@example.test", "owner@example.test"], members.Select(member => member.Email));
        Assert.Empty(members.Single(member => member.UserId == bob.UserId).Roles);
        Assert.Equal("Team", Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, token))).Name);
        Assert.Equal(1, await host.WithDbAsync(db => db.Set<LyraOrganization>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Equal(HttpStatusCode.Created, (await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Another"), carol.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_organization_manager_does_not_see_the_remote_address_of_an_impersonation_an_administrator_started()
    {
        await using var host = await StartAsync(WithRemoteAddress(Settings(), "198.51.100.23"));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var otherAdmin = await host.SignInAdministratorAsync("other-admin@example.test");
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var byAdmin = await host.ImpersonateAsync(admin, bob.UserId, team.Id);
        await host.PostAsync(IdentityRoutes.ImpersonationStop, null, byAdmin.AccessToken);
        host.Time.Advance(TimeSpan.FromMinutes(1));
        var byOwner = await host.ImpersonateAsync(owner, bob.UserId, team.Id);
        var ownerToken = (await ReadAsync<AccessTokenResponse>(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, byOwner.AccessToken))).AccessToken;

        // The administrator loses the role afterwards: the record keeps how it was started.
        await host.SendAsync(HttpMethod.Delete, IdentityRoutes.UserAdministrator.Replace("{userId}", admin.UserId.ToString(), StringComparison.Ordinal), accessToken: otherAdmin.AccessToken);
        var managerView = await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync($"{IdentityRoutes.Impersonations}?organizationId={team.Id}", ownerToken));
        var administratorView = await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync(IdentityRoutes.Impersonations, otherAdmin.AccessToken));
        var rows = await host.AuditRowsAsync();

        Assert.Equal(
            [(byOwner.ImpersonationId, "198.51.100.23", Reason), (byAdmin.ImpersonationId, null, Reason)],
            managerView.Items.Select(record => (record.Id, record.IpAddress, record.Reason)));
        Assert.Equal(["198.51.100.23", "198.51.100.23"], administratorView.Items.Select(record => record.IpAddress));
        Assert.Equal([true, false], rows.Select(row => row.StartedByAdministrator));
    }

    [Fact]
    public async Task Each_membership_says_whether_the_user_manages_the_organization()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        await host.AddMemberAsync(owner, team.Id, admin.Email);

        async Task<bool> ManagesAsync(TestSession user) =>
            Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, user.AccessToken))).Manages;

        Assert.True(await ManagesAsync(owner));
        Assert.True(await ManagesAsync(admin));
        Assert.False(await ManagesAsync(bob));
        Assert.False(Assert.Single((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, bob.AccessToken))).Organizations).Manages);
        Assert.True(Assert.Single((await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, owner.AccessToken))).Organizations).Manages);
    }

    [Fact]
    public async Task With_roles_a_member_manages_the_organization_only_through_the_manage_permission()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        await host.AddMemberAsync(owner, team.Id, bob.Email, manager.Id);
        await host.AddMemberAsync(owner, team.Id, carol.Email);

        Assert.True(Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, bob.AccessToken))).Manages);
        Assert.False(Assert.Single(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, carol.AccessToken))).Manages);
    }

    [Theory]
    [InlineData(IdentityAuthorizationMode.None)]
    [InlineData(IdentityAuthorizationMode.Roles)]
    [InlineData(IdentityAuthorizationMode.ResourcePermissions)]
    public async Task The_organizations_read_at_once_are_those_the_check_per_organization_says_the_user_manages(IdentityAuthorizationMode mode)
    {
        await using var host = await StartAsync(Settings(mode));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var dave = await host.SignInAsync("dave@example.test");
        var other = await host.CreateOrganizationAsync(carol, "Other");
        Guid[] manager = mode == IdentityAuthorizationMode.None ? [] : [(await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization)).Id];
        await host.AddMemberAsync(owner, team.Id, bob.Email, manager);
        await host.AddMemberAsync(owner, team.Id, dave.Email, manager);
        await host.AddMemberAsync(owner, team.Id, admin.Email);
        await host.AddMemberAsync(owner, team.Id, carol.Email);
        await host.AddMemberAsync(carol, other.Id, owner.Email);
        await host.SetDisabledAsync(dave.UserId);

        foreach (var user in new[] { admin, owner, bob, carol, dave })
        {
            var expected = new HashSet<Guid>();
            // Among the organizations the user belongs to: an administrator holds every permission, in organizations it is not part of too.
            foreach (var organizationId in new[] { team.Id, other.Id })
            {
                if (await host.WithServiceAsync<IIdentityAuthorization, bool>(authorization => authorization.IsMemberAsync(user.UserId, organizationId, TestContext.Current.CancellationToken))
                    && await host.WithServiceAsync<OrganizationRights, bool>(rights => rights.ManagesAsync(user.UserId, organizationId, TestContext.Current.CancellationToken)))
                {
                    expected.Add(organizationId);
                }
            }

            var grouped = await host.WithServiceAsync<OrganizationRights, HashSet<Guid>>(rights => rights.ManagedOrganizationsAsync(user.UserId, TestContext.Current.CancellationToken));
            var any = await host.WithServiceAsync<OrganizationRights, bool>(rights => rights.ManagesAnyAsync(user.UserId, TestContext.Current.CancellationToken));
            Assert.True(expected.SetEquals(grouped), $"{user.Email} in {mode}");
            Assert.Equal(expected.Count > 0, any);
        }
    }

    private static HostSettings WithRemoteAddress(HostSettings settings, string address) => new()
    {
        Identity = settings.Identity,
        Map = app =>
        {
            // The test client has no remote address: this one stands for the connection's.
            app.Use((context, next) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse(address);
                return next(context);
            });
            settings.Map!(app);
        },
    };
}
