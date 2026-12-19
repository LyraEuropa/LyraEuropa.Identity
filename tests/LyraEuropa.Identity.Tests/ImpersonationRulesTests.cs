using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>Who may view the application as whom: every start is decided on the server, from the database.</summary>
public sealed class ImpersonationRulesTests
{
    [Fact]
    public async Task An_administrator_views_the_application_as_a_plain_user_and_the_audit_trail_records_it()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();

        var started = await host.ImpersonateAsync(admin, bob.UserId);
        var who = await host.WhoAmIAsync(started.AccessToken);
        var profile = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, started.AccessToken));
        var row = await host.SingleAuditRowAsync();

        Assert.Equal(new WhoAmIAnswer(bob.UserId, admin.UserId, started.ImpersonationId, true), who);
        Assert.Equal("bob@example.test", profile.Email);
        Assert.Equal(started.ImpersonationId, row.Id);
        Assert.Equal((admin.UserId, "admin@example.test", bob.UserId, "bob@example.test"), (row.ActorUserId, row.ActorEmail, row.TargetUserId, row.TargetEmail));
        Assert.Null(row.OrganizationId);
        Assert.Equal(Reason, row.Reason);
        Assert.Equal(host.Time.GetUtcNow().UtcDateTime, row.StartedAt);
        Assert.Equal(row.StartedAt.AddMinutes(30), row.ExpiresAt);
        Assert.Equal(UserProfiles.Utc(row.ExpiresAt), started.EndsAt);
        Assert.Null(row.EndedAt);
        Assert.Null(row.EndReason);
    }

    [Fact]
    public async Task Nobody_views_as_an_administrator_nor_as_itself_nor_as_an_unknown_or_disabled_account()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var other = await host.SignInAdministratorAsync("other-admin@example.test");
        await host.PostAsync(IdentityRoutes.UserDisable.Replace("{userId}", bob.UserId.ToString(), StringComparison.Ordinal), null, admin.AccessToken);

        await AssertProblemAsync(await host.StartImpersonationAsync(admin, other.UserId), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(admin, admin.UserId), HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(await host.StartImpersonationAsync(admin, Guid.NewGuid()), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(await host.StartImpersonationAsync(admin, bob.UserId), HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task An_administrator_naming_an_organization_needs_a_target_that_belongs_to_it()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var other = await host.CreateOrganizationAsync(owner, "Other");
        await host.AddMemberAsync(owner, team.Id, bob.Email);

        await AssertProblemAsync(await host.StartImpersonationAsync(admin, bob.UserId, Guid.NewGuid()), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(await host.StartImpersonationAsync(admin, bob.UserId, other.Id), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await host.ImpersonateAsync(admin, bob.UserId, team.Id);

        Assert.Equal(team.Id, (await host.SingleAuditRowAsync()).OrganizationId);
    }

    [Fact]
    public async Task A_plain_member_views_as_nobody()
    {
        await using var host = await StartAsync(Settings());
        var (owner, bob, team) = await host.SetUpTeamWithoutAdministratorAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);

        await AssertProblemAsync(await host.StartImpersonationAsync(bob, owner.UserId), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(bob, owner.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task An_organization_owner_views_as_a_plain_member_of_its_organization()
    {
        await using var host = await StartAsync(Settings());
        var (owner, bob, team) = await host.SetUpTeamWithoutAdministratorAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);

        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        var started = await host.ImpersonateAsync(owner, bob.UserId, team.Id);

        Assert.Equal(new WhoAmIAnswer(bob.UserId, owner.UserId, started.ImpersonationId, true), await host.WhoAmIAsync(started.AccessToken));
        Assert.Equal(team.Id, (await host.SingleAuditRowAsync()).OrganizationId);
    }

    [Fact]
    public async Task An_organization_manager_never_crosses_into_another_organization()
    {
        await using var host = await StartAsync(Settings());
        var (owner, bob, team) = await host.SetUpTeamWithoutAdministratorAsync();
        var otherOwner = await host.SignInAsync("other-owner@example.test");
        var carol = await host.SignInAsync("carol@example.test");
        var other = await host.CreateOrganizationAsync(otherOwner, "Other");
        await host.AddMemberAsync(otherOwner, other.Id, bob.Email);
        await host.AddMemberAsync(owner, team.Id, carol.Email);
        await host.AddMemberAsync(otherOwner, other.Id, carol.Email);

        // Bob belongs to the other organization only; carol to both, and the other one is not the owner's to manage.
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, other.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, carol.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task An_organization_manager_never_views_as_another_owner_or_an_administrator()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email, await host.OwnerRoleIdAsync());
        await host.AddMemberAsync(owner, team.Id, admin.Email);

        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, admin.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task Without_organizations_only_an_administrator_views_as_someone_else()
    {
        var organizationId = Guid.NewGuid();
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options => options.Impersonation.Enabled = true,
            Seed = async db =>
            {
                db.Add(new LyraOrganization { Id = organizationId, Name = "Seeded", Slug = "seeded", CreatedAt = DateTime.UtcNow });
                await db.SaveChangesAsync();
            },
        });
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var carol = await host.SignInAsync("carol@example.test");

        await AssertProblemAsync(await host.StartImpersonationAsync(carol, bob.UserId, organizationId), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await host.ImpersonateAsync(admin, bob.UserId);
    }

    [Fact]
    public async Task With_roles_the_target_must_hold_no_permission_the_manager_lacks()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ReportRead);
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        await host.AssignAsync(admin, bob.UserId, reader.Id, team.Id);

        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await host.AssignAsync(admin, owner.UserId, reader.Id, team.Id);
        await host.ImpersonateAsync(owner, bob.UserId, team.Id);
    }

    [Fact]
    public async Task With_roles_an_application_wide_role_the_manager_lacks_keeps_the_target_out_of_reach()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Reader", TestAppEndpoints.ReportRead);
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        await host.AssignAsync(admin, bob.UserId, reader.Id);

        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await host.AssignAsync(admin, owner.UserId, reader.Id);
        await host.ImpersonateAsync(owner, bob.UserId, team.Id);
    }

    [Fact]
    public async Task With_roles_a_manager_who_is_not_an_owner_views_as_a_plain_member_but_never_as_another_manager()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.Roles));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        await host.AddMemberAsync(owner, team.Id, bob.Email, manager.Id);
        await host.AddMemberAsync(owner, team.Id, carol.Email);

        // Bob manages without owning: he views as carol, the owner never views as him.
        await host.ImpersonateAsync(bob, carol.UserId, team.Id);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task With_resource_permissions_every_grant_of_the_target_must_be_held_by_the_manager()
    {
        await using var host = await StartAsync(Settings(IdentityAuthorizationMode.ResourcePermissions));
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var reader = await host.CreateRoleAsync(admin, "Project reader", TestAppEndpoints.ProjectRead);
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var applicationWide = new ResourcePermissionGrant(bob.UserId, "project", "p1", TestAppEndpoints.ProjectRead);
        var inTeam = new ResourcePermissionGrant(bob.UserId, "project", "p2", TestAppEndpoints.ProjectRead);
        await GrantAsync(host, admin, applicationWide, null);
        await GrantAsync(host, admin, inTeam, team.Id);

        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);

        // The same application-wide grant, and the permission through a role in the organization, cover bob's two grants.
        await GrantAsync(host, admin, applicationWide with { UserId = owner.UserId }, null);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await host.AssignAsync(admin, owner.UserId, reader.Id, team.Id);
        await host.ImpersonateAsync(owner, bob.UserId, team.Id);
    }

    private static async Task GrantAsync(IdentityTestHost host, TestSession admin, ResourcePermissionGrant grant, Guid? organizationId)
    {
        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.ResourcePermissions, grant, admin.AccessToken, organization: organizationId);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }
}
