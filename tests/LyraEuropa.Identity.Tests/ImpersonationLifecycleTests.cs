using static LyraEuropa.Identity.Tests.Infrastructure.ImpersonationActions;

namespace LyraEuropa.Identity.Tests;

/// <summary>An impersonation is bound to the actor's session and ends on stop, sign-out, expiry, or when the rules stop allowing it.</summary>
public sealed class ImpersonationLifecycleTests
{
    [Fact]
    public async Task The_access_token_describes_the_target_and_carries_the_real_actor()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();

        var started = await host.ImpersonateAsync(admin, bob.UserId);
        var payload = Payload(started.AccessToken);
        var actor = payload.GetProperty(IdentityClaimTypes.Actor);

        Assert.Equal(bob.UserId.ToString(), payload.GetProperty(IdentityClaimTypes.UserId).GetString());
        Assert.Equal("bob@example.test", payload.GetProperty(IdentityClaimTypes.Email).GetString());
        Assert.Equal(admin.UserId.ToString(), actor.GetProperty("sub").GetString());
        Assert.Equal("admin@example.test", actor.GetProperty("email").GetString());
        Assert.Equal(started.ImpersonationId.ToString(), payload.GetProperty(IdentityClaimTypes.Impersonation).GetString());
        Assert.Equal(Payload(admin.AccessToken).GetProperty(IdentityClaimTypes.SessionId).GetString(), payload.GetProperty(IdentityClaimTypes.SessionId).GetString());
        Assert.False(payload.TryGetProperty(IdentityClaimTypes.Administrator, out _));
    }

    [Fact]
    public async Task While_it_runs_the_actors_earlier_token_is_refused_and_every_renewal_keeps_it()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);

        var earlier = await host.GetAsync(WhoAmI, admin.AccessToken);
        var renewal = await host.RefreshAsync(admin.Cookie);
        var renewed = await ReadAsync<AccessTokenResponse>(renewal);

        Assert.Equal(HttpStatusCode.Unauthorized, earlier.StatusCode);
        Assert.NotNull(CookieOf(renewal));
        Assert.Equal(new WhoAmIAnswer(bob.UserId, admin.UserId, started.ImpersonationId, true), await host.WhoAmIAsync(renewed.AccessToken));
    }

    [Fact]
    public async Task Stop_ends_it_answers_the_actors_own_token_and_the_impersonation_token_can_no_longer_be_replayed()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);
        host.Time.Advance(TimeSpan.FromMinutes(2));

        var own = await ReadAsync<AccessTokenResponse>(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, started.AccessToken));
        var replayed = await host.GetAsync(WhoAmI, started.AccessToken);
        var row = await host.SingleAuditRowAsync();

        Assert.Equal(new WhoAmIAnswer(admin.UserId, null, null, false), await host.WhoAmIAsync(own.AccessToken));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Users, own.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, replayed.StatusCode);
        Assert.Equal((host.Time.GetUtcNow().UtcDateTime, ImpersonationEndReasons.Stopped), (row.EndedAt, row.EndReason));
    }

    [Fact]
    public async Task Stop_without_an_impersonation_is_refused()
    {
        await using var host = await StartAsync(Settings());
        var (admin, _) = await host.SignInAdministratorAndBobAsync();

        await AssertProblemAsync(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, admin.AccessToken), HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task It_ends_on_its_own_when_its_duration_runs_out()
    {
        await using var host = await StartAsync(Settings(more: options => options.Impersonation.Duration = TimeSpan.FromMinutes(1)));
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);
        host.Time.Advance(TimeSpan.FromSeconds(61));

        var afterExpiry = await host.GetAsync(WhoAmI, started.AccessToken);
        var own = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(admin.Cookie));
        var audit = await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync(IdentityRoutes.Impersonations, own.AccessToken));
        var record = Assert.Single(audit.Items);

        Assert.Equal(HttpStatusCode.Unauthorized, afterExpiry.StatusCode);
        Assert.Equal(new WhoAmIAnswer(admin.UserId, null, null, false), await host.WhoAmIAsync(own.AccessToken));
        Assert.Equal((record.ExpiresAt, ImpersonationEndReasons.Expired), (record.EndedAt!.Value, record.EndReason));
        Assert.Equal(started.EndsAt, record.ExpiresAt);
        Assert.Null((await host.SingleAuditRowAsync()).EndedAt);
    }

    [Fact]
    public async Task It_never_outlives_the_session_it_started_from()
    {
        await using var host = await StartAsync(Settings(more: options => options.Sessions.AbsoluteLifetime = TimeSpan.FromMinutes(10)));
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        host.Time.Advance(TimeSpan.FromMinutes(1));

        var started = await host.ImpersonateAsync(admin, bob.UserId);
        var sessionEnd = await host.WithDbAsync(db => db.Set<LyraSession>().Where(session => session.UserId == admin.UserId)
            .Select(session => session.AbsoluteExpiresAt).SingleAsync(TestContext.Current.CancellationToken));

        Assert.Equal(sessionEnd, (await host.SingleAuditRowAsync()).ExpiresAt);
        Assert.Equal(UserProfiles.Utc(sessionEnd), started.EndsAt);
    }

    [Fact]
    public async Task Signing_out_ends_it()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var started = await host.ImpersonateAsync(admin, bob.UserId);

        var logout = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, cookie: admin.Cookie, guard: true);

        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, started.AccessToken)).StatusCode);
        Assert.Equal(ImpersonationEndReasons.SignedOut, (await host.SingleAuditRowAsync()).EndReason);
    }

    [Fact]
    public async Task Ending_the_actors_sessions_ends_it()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var other = await host.SignInAdministratorAsync("other-admin@example.test");
        var started = await host.ImpersonateAsync(admin, bob.UserId);

        await host.PostAsync(IdentityRoutes.UserDisable.Replace("{userId}", admin.UserId.ToString(), StringComparison.Ordinal), null, other.AccessToken);

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, started.AccessToken)).StatusCode);
        Assert.Equal(ImpersonationEndReasons.SessionEnded, (await host.SingleAuditRowAsync()).EndReason);
    }

    [Fact]
    public async Task Disabling_the_target_refuses_its_token_at_once_and_the_next_renewal_ends_it()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var other = await host.SignInAdministratorAsync("other-admin@example.test");
        var started = await host.ImpersonateAsync(admin, bob.UserId);

        await host.PostAsync(IdentityRoutes.UserDisable.Replace("{userId}", bob.UserId.ToString(), StringComparison.Ordinal), null, other.AccessToken);
        var refused = await host.GetAsync(WhoAmI, started.AccessToken);
        var own = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(admin.Cookie));

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(new WhoAmIAnswer(admin.UserId, null, null, false), await host.WhoAmIAsync(own.AccessToken));
        Assert.Equal(ImpersonationEndReasons.NoLongerAllowed, (await host.SingleAuditRowAsync()).EndReason);
    }

    [Fact]
    public async Task A_renewal_ends_it_once_the_target_holds_as_much_as_the_manager()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var started = await host.ImpersonateAsync(owner, bob.UserId, team.Id);

        await host.AssignAsync(admin, bob.UserId, await host.OwnerRoleIdAsync(), team.Id);
        var own = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(owner.Cookie));

        Assert.Equal(new WhoAmIAnswer(owner.UserId, null, null, false), await host.WhoAmIAsync(own.AccessToken));
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(WhoAmI, started.AccessToken)).StatusCode);
        Assert.Equal(ImpersonationEndReasons.NoLongerAllowed, (await host.SingleAuditRowAsync()).EndReason);
    }

    [Fact]
    public async Task A_deleted_target_ends_it_at_the_next_renewal_and_the_audit_record_stays()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        await host.ImpersonateAsync(admin, bob.UserId);

        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == bob.UserId).ExecuteDeleteAsync(TestContext.Current.CancellationToken));
        var own = await ReadAsync<AccessTokenResponse>(await host.RefreshAsync(admin.Cookie));
        var row = await host.SingleAuditRowAsync();

        Assert.Equal(admin.UserId, (await host.WhoAmIAsync(own.AccessToken)).UserId);
        Assert.Equal((bob.UserId, "bob@example.test", ImpersonationEndReasons.NoLongerAllowed), (row.TargetUserId, row.TargetEmail, row.EndReason));
    }

    [Fact]
    public async Task Sensitive_actions_are_refused_while_viewing_as_someone_else()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var carol = await host.SignInAsync("carol@example.test");
        var token = (await host.ImpersonateAsync(admin, bob.UserId)).AccessToken;

        HttpResponseMessage[] restricted =
        [
            await host.SendAsync(HttpMethod.Put, IdentityRoutes.Me, new UpdateProfileRequest("Changed"), token),
            await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, "another-long-password"), token),
            await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, token),
            await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest("123456", Password), token),
            await host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest(Password), token),
            await host.StartImpersonationAsync(new TestSession(bob.UserId, bob.Email, token, bob.Cookie), carol.UserId),
            await host.GetAsync(IdentityRoutes.Impersonations, token),
            await host.PostAsync("/app/api-keys", null, token),
        ];

        foreach (var response in restricted)
        {
            await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.ImpersonationRestricted);
        }

        Assert.Equal("bob@example.test", (await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, token))).Email);
        await AssertProblemAsync(await host.GetAsync(IdentityRoutes.Users, token), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.OK, (await host.PostAsync("/app/api-keys", null, carol.AccessToken)).StatusCode);
        Assert.Single(await host.AuditRowsAsync());
    }

    [Fact]
    public async Task The_audit_trail_shows_every_record_to_an_administrator_and_its_own_organization_to_a_manager()
    {
        await using var host = await StartAsync(Settings());
        var (admin, owner, bob, team) = await host.SetUpTeamAsync();
        var other = await host.CreateOrganizationAsync(admin, "Other");
        await host.AddMemberAsync(owner, team.Id, bob.Email);
        var byOwner = await host.ImpersonateAsync(owner, bob.UserId, team.Id);
        var own = await ReadAsync<AccessTokenResponse>(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, byOwner.AccessToken));
        host.Time.Advance(TimeSpan.FromMinutes(1));
        var byAdmin = await host.ImpersonateAsync(admin, bob.UserId);
        var adminOwn = await ReadAsync<AccessTokenResponse>(await host.PostAsync(IdentityRoutes.ImpersonationStop, null, byAdmin.AccessToken));
        var ownerSession = owner with { AccessToken = own.AccessToken };

        var all = await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync(IdentityRoutes.Impersonations, adminOwn.AccessToken));
        var firstPage = await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync($"{IdentityRoutes.Impersonations}?take=1&skip=1", adminOwn.AccessToken));
        var teamOnly = await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync($"{IdentityRoutes.Impersonations}?organizationId={team.Id}", ownerSession.AccessToken));

        Assert.Equal([byAdmin.ImpersonationId, byOwner.ImpersonationId], all.Items.Select(record => record.Id));
        Assert.Equal((2, byOwner.ImpersonationId), (firstPage.Total, Assert.Single(firstPage.Items).Id));
        var record = Assert.Single(teamOnly.Items);
        Assert.Equal((owner.UserId, "owner@example.test", bob.UserId, team.Id, Reason), (record.ActorUserId, record.ActorEmail, record.TargetUserId, record.OrganizationId, record.Reason));
        Assert.Equal(ImpersonationEndReasons.Stopped, record.EndReason);
        await AssertProblemAsync(await host.GetAsync(IdentityRoutes.Impersonations, ownerSession.AccessToken), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.GetAsync($"{IdentityRoutes.Impersonations}?organizationId={other.Id}", ownerSession.AccessToken), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        await AssertProblemAsync(await host.GetAsync($"{IdentityRoutes.Impersonations}?organizationId={team.Id}", bob.AccessToken), HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
    }

    [Fact]
    public async Task A_running_record_has_no_end_and_the_feature_is_announced()
    {
        await using var host = await StartAsync(Settings());
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var other = await host.SignInAdministratorAsync("other-admin@example.test");
        await host.ImpersonateAsync(admin, bob.UserId);

        var record = Assert.Single((await ReadAsync<PagedResult<ImpersonationRecord>>(await host.GetAsync(IdentityRoutes.Impersonations, other.AccessToken))).Items);
        var features = await ReadAsync<IdentityFeatures>(await host.GetAsync(IdentityRoutes.Features));

        Assert.Null(record.EndedAt);
        Assert.Null(record.EndReason);
        Assert.True(features.ImpersonationEnabled);
    }

    [Fact]
    public async Task Turned_off_by_default_and_a_malformed_start_is_refused()
    {
        await using (var off = await StartAsync())
        {
            var (admin, bob) = await off.SignInAdministratorAndBobAsync();
            await AssertProblemAsync(await off.StartImpersonationAsync(admin, bob.UserId), HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
            Assert.False((await ReadAsync<IdentityFeatures>(await off.GetAsync(IdentityRoutes.Features))).ImpersonationEnabled);
        }

        await using var host = await StartAsync(Settings());
        var (actor, target) = await host.SignInAdministratorAndBobAsync();
        HttpResponseMessage[] malformed =
        [
            await host.StartImpersonationAsync(actor, target.UserId, reason: "   "),
            await host.StartImpersonationAsync(actor, target.UserId, reason: new string('x', StartImpersonationRequest.MaximumReasonLength + 1)),
            await host.StartImpersonationAsync(actor, Guid.Empty),
            await host.PostAsync(IdentityRoutes.Impersonation, new { userId = target.UserId }, actor.AccessToken),
            await host.SendAsync(HttpMethod.Post, IdentityRoutes.Impersonation, null, actor.AccessToken),
        ];

        foreach (var response in malformed)
        {
            await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        }

        Assert.Empty(await host.AuditRowsAsync());
    }
}
