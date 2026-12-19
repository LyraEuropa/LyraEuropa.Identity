using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Options;
using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Impersonation is reserved to administrators of the whole application by default: any user can create an organization and add an
/// existing account to it by e-mail, so an organization manager views as someone only when the host opts in, and then only as a member of
/// an organization it manages.
/// </summary>
public sealed class ImpersonationAdministratorsOnlyTests
{
    [Fact]
    public async Task By_default_a_self_made_organization_gives_no_way_to_view_as_an_account_added_to_it()
    {
        await using var host = await StartAsync(AdministratorsOnlySettings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var carol = await host.SignInAsync("carol@example.test");

        // Mallory creates an organization (any user may, by default) and adds bob's existing account to it by e-mail, without his consent.
        var mallory = await host.SignInAsync("mallory@example.test");
        var own = await host.CreateOrganizationAsync(mallory, "Own");
        await host.AddMemberAsync(mallory, own.Id, bob.Email);

        async Task<string> AnswerAsync(TestSession actor, Guid targetId, Guid? organizationId, string reason = Reason)
        {
            var response = await host.StartImpersonationAsync(actor, targetId, organizationId, reason);
            return $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
        }

        // Mallory, who manages that organization, gets the very answer of carol, who belongs to none, whoever and wherever she names.
        string[] answers =
        [
            await AnswerAsync(mallory, bob.UserId, own.Id),
            await AnswerAsync(mallory, bob.UserId, null),
            await AnswerAsync(mallory, Guid.NewGuid(), own.Id),
            await AnswerAsync(mallory, admin.UserId, own.Id),
            await AnswerAsync(mallory, bob.UserId, Guid.NewGuid()),
            await AnswerAsync(mallory, bob.UserId, own.Id, " "),
            await AnswerAsync(carol, bob.UserId, own.Id),
            await AnswerAsync(carol, Guid.NewGuid(), null),
        ];

        Assert.Single(answers.Distinct(StringComparer.Ordinal));
        Assert.Equal("You may not do this.", await AssertProblemAsync(await host.StartImpersonationAsync(mallory, bob.UserId, own.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        Assert.Empty(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task By_default_an_organization_owner_views_as_nobody_while_an_administrator_still_views_as_its_members()
    {
        await using var host = await StartAsync(AdministratorsOnlySettings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);

        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(bob, owner.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Empty(await host.AuditRowsAsync());

        var inTeam = await host.ImpersonateAsync(admin, bob.UserId, team.Id);
        Assert.Equal(new WhoAmIAnswer(bob.UserId, admin.UserId, inTeam.ImpersonationId, true), await host.WhoAmIAsync(inTeam.AccessToken));
        var own = await ReadAsync<AccessTokenResponse>(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, inTeam.AccessToken));
        var anywhere = await host.ImpersonateAsync(admin with { AccessToken = own.AccessToken }, owner.UserId);
        Assert.Equal(new WhoAmIAnswer(owner.UserId, admin.UserId, anywhere.ImpersonationId, true), await host.WhoAmIAsync(anywhere.AccessToken));

        var rows = await host.AuditRowsAsync();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row => Assert.True(row.StartedByAdministrator));
        Assert.Equal(ImpersonationEndReasons.Stopped, rows[0].EndReason);
    }

    [Fact]
    public async Task With_organization_managers_allowed_a_manager_views_as_a_member_of_its_organization_and_never_as_anyone_else()
    {
        await using var host = await StartAsync(Settings());
        var (owner, bob, team) = await host.SetUpTeamWithoutAdministratorAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var carol = await host.SignInAsync("carol@example.test");

        Assert.Equal("No such member.", await AssertProblemAsync(await host.StartImpersonationAsync(owner, carol.UserId, team.Id), HttpStatusCode.NotFound, IdentityErrorCodes.NotFound));
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, carol.UserId), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.StartImpersonationAsync(owner, bob.UserId), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);

        var started = await host.ImpersonateAsync(owner, bob.UserId, team.Id);

        Assert.Equal(new WhoAmIAnswer(bob.UserId, owner.UserId, started.ImpersonationId, true), await host.WhoAmIAsync(started.AccessToken));
        Assert.False((await host.SingleAuditRowAsync()).StartedByAdministrator);
    }

    [Fact]
    public async Task Withdrawing_the_opt_in_refuses_the_managers_running_impersonations_and_keeps_the_administrators()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var byManager = await host.ImpersonateAsync(owner, bob.UserId, team.Id);
        var byAdministrator = await host.ImpersonateAsync(admin, bob.UserId, team.Id);

        // The host withdraws the opt-in (a configuration change and a restart, on the same database).
        host.App.Services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.Impersonation.AllowOrganizationManagers = false;
        var refused = await host.GetAsync(WhoAmI, byManager.AccessToken);
        var stillAdministrator = await host.WhoAmIAsync(byAdministrator.AccessToken);
        host.Time.Advance(TimeSpan.FromMinutes(1));
        var own = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(owner.Cookie));
        var rows = await host.AuditRowsAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(new WhoAmIAnswer(bob.UserId, admin.UserId, byAdministrator.ImpersonationId, true), stillAdministrator);
        Assert.Equal(new WhoAmIAnswer(owner.UserId, null, null, false), await host.WhoAmIAsync(own.AccessToken));
        var managerRow = Assert.Single(rows, row => row.Id == byManager.ImpersonationId);
        Assert.Equal((host.Time.GetUtcNow().UtcDateTime, ImpersonationEndReasons.NoLongerAllowed), (managerRow.EndedAt, managerRow.EndReason));
        Assert.Null(Assert.Single(rows, row => row.Id == byAdministrator.ImpersonationId).EndedAt);
        await AssertProblemAsync(
            await host.StartImpersonationAsync(owner with { AccessToken = own.AccessToken }, bob.UserId, team.Id), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task A_manager_promoted_administrator_after_its_start_gets_its_own_token_back_at_renewal_once_the_opt_in_is_withdrawn()
    {
        await using var host = await StartAsync(Settings());
        var (_, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var byManager = await host.ImpersonateAsync(owner, bob.UserId, team.Id);

        // The manager becomes an administrator, then the host withdraws the opt-in: the impersonation was started by a manager, as its audit
        // row says, so the administrator path must not renew it.
        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == owner.UserId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.IsAdministrator, true), TestContext.Current.CancellationToken));
        host.App.Services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value.Impersonation.AllowOrganizationManagers = false;
        host.Time.Advance(TimeSpan.FromMinutes(1));
        var renewed = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(owner.Cookie));

        Assert.Equal(new WhoAmIAnswer(owner.UserId, null, null, false), await host.WhoAmIAsync(renewed.AccessToken));
        var row = await host.SingleAuditRowAsync();
        Assert.Equal((byManager.ImpersonationId, host.Time.GetUtcNow().UtcDateTime, ImpersonationEndReasons.NoLongerAllowed), (row.Id, row.EndedAt, row.EndReason));
    }

    [Fact]
    public async Task By_default_an_administrators_impersonation_keeps_renewing()
    {
        await using var host = await StartAsync(AdministratorsOnlySettings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);

        host.Time.Advance(TimeSpan.FromMinutes(1));
        var renewed = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(admin.Cookie));

        Assert.Equal(new WhoAmIAnswer(bob.UserId, admin.UserId, started.ImpersonationId, true), await host.WhoAmIAsync(renewed.AccessToken));
        Assert.Null((await host.SingleAuditRowAsync()).EndedAt);
    }

    [Fact]
    public async Task By_default_an_organization_manager_reads_no_audit_trail_and_gets_the_answer_of_a_plain_user()
    {
        await using var host = await StartAsync(AdministratorsOnlySettings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var carol = await host.SignInAsync("carol@example.test");
        var started = await host.ImpersonateAsync(admin, bob.UserId, team.Id);
        var adminOwn = await ReadAsync<AccessTokenResponse>(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, started.AccessToken));

        async Task<string> AnswerAsync(TestSession reader, string query)
        {
            var response = await host.GetAsync($"{IdentityRoutes.Impersonations}{query}", reader.AccessToken);
            return $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
        }

        string[] answers =
        [
            await AnswerAsync(owner, $"?organizationId={team.Id}"),
            await AnswerAsync(owner, string.Empty),
            await AnswerAsync(owner, $"?organizationId={Guid.NewGuid()}"),
            await AnswerAsync(carol, $"?organizationId={team.Id}"),
        ];

        Assert.Single(answers.Distinct(StringComparer.Ordinal));
        await AssertProblemAsync(await host.GetAsync($"{IdentityRoutes.Impersonations}?organizationId={team.Id}", owner.AccessToken), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(1, (await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync($"{IdentityRoutes.Impersonations}?organizationId={team.Id}", adminOwn.AccessToken))).Total);
    }

    [Fact]
    public async Task Features_tell_whether_organization_managers_may_view_as_their_members()
    {
        await using var administratorsOnly = await StartAsync(AdministratorsOnlySettings());
        await using var withManagers = await StartAsync(Settings());
        await using var managersWithoutImpersonation = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.Organizations.Enabled = true;
                options.Impersonation.AllowOrganizationManagers = true;
            },
        });

        var defaults = await ReadAsync<IdentityFeatures>(await administratorsOnly.GetAsync(IdentityRoutes.Features));
        var optedIn = await ReadAsync<IdentityFeatures>(await withManagers.GetAsync(IdentityRoutes.Features));
        var off = await ReadAsync<IdentityFeatures>(await managersWithoutImpersonation.GetAsync(IdentityRoutes.Features));

        Assert.Equal((true, false), (defaults.ImpersonationEnabled, defaults.ImpersonationByOrganizationManagers));
        Assert.Equal((true, true), (optedIn.ImpersonationEnabled, optedIn.ImpersonationByOrganizationManagers));
        Assert.Equal((false, false), (off.ImpersonationEnabled, off.ImpersonationByOrganizationManagers));
    }
}
