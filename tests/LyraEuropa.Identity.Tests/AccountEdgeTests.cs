namespace LyraEuropa.Identity.Tests;

/// <summary>Account edges: empty bodies, display names, and registrations of one address that interleave or that the database refuses.</summary>
public sealed class AccountEdgeTests
{
    private const string OtherPassword = "another-long-password";

    [Fact]
    public async Task An_empty_registration_body_is_refused_and_creates_nothing()
    {
        await using var host = await StartAsync();

        var response = await host.PostJsonAsync(IdentityRoutes.Register, "null");

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task A_valid_address_with_a_blank_display_name_is_refused_and_creates_nothing(string displayName)
    {
        await using var host = await StartAsync();

        var response = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("blank-name@example.test", Password, displayName));

        var title = await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Contains("display name", title, StringComparison.Ordinal);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_profile_update_with_an_empty_body_is_refused_and_keeps_the_name()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("profile-null@example.test");

        var response = await host.SendJsonAsync(HttpMethod.Put, IdentityRoutes.Me, "null", session.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal("Test User", (await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken))).DisplayName);
    }

    [Fact]
    public async Task A_password_change_with_an_empty_body_is_a_wrong_password_that_counts_and_keeps_the_password()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("change-null@example.test");
        var hashBefore = await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.PasswordHash).SingleAsync(TestContext.Current.CancellationToken));

        var response = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.ChangePassword, "null", session.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        var user = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, user.FailedLoginCount);
        Assert.Equal(hashBefore, user.PasswordHash);
    }

    [Fact]
    public async Task Two_registrations_of_one_address_at_once_get_the_same_answer_and_the_loser_mails_the_winner_a_reset_link()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Services = hook.Register });
        HttpResponseMessage? winner = null;
        // Another registration of the address is saved after this one checked that the address is free, before it saves its own.
        hook.Arm(
            CommandHook.Inserts("users"),
            async () => winner = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("raced@example.test", OtherPassword, "Winner")));

        var loser = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("raced@example.test", Password, "Loser"));

        Assert.Equal(1, hook.Fired);
        Assert.NotNull(winner);
        Assert.Equal(HttpStatusCode.Accepted, winner.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, loser.StatusCode);
        Assert.Empty(await loser.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        var stored = Assert.Single(await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().ToListAsync(TestContext.Current.CancellationToken)));
        Assert.Equal("Winner", stored.DisplayName);
        Assert.Equal(["confirm", "reset"], host.Email!.Sent.Where(sent => sent.Email == "raced@example.test").Select(sent => sent.Kind));
        // The loser's password opens nothing; the winner's is the account's, still waiting for its confirmation.
        await AssertProblemAsync(await host.LoginAsync("raced@example.test"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        await AssertProblemAsync(await host.LoginAsync("raced@example.test", OtherPassword), HttpStatusCode.Forbidden, IdentityErrorCodes.EmailNotConfirmed);
    }

    [Fact]
    public async Task A_registration_the_database_refuses_for_another_reason_fails_and_creates_nothing()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            // The application's database refuses the row for a reason of its own, not the unique address.
            Seed = db => db.Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER refuse_accounts BEFORE INSERT ON identity_users BEGIN SELECT RAISE(ABORT, 'refused by the application'); END;"),
        });

        var response = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("refused@example.test", Password, "Refused"));

        // The failure is not mistaken for a known address: it surfaces as a server error (the development exception page here).
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Contains(nameof(DbUpdateException), body, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, body, StringComparison.Ordinal);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Empty(host.Email!.Sent);
    }
}
