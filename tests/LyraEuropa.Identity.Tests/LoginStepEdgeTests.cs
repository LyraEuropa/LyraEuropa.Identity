namespace LyraEuropa.Identity.Tests;

/// <summary>Sign-in edges: empty bodies, an account changed between the two steps, and locks or second steps that interleave.</summary>
public sealed class LoginStepEdgeTests
{
    private const string UnknownRecoveryCode = "AAAA-BBBB-CCCC-DDDD";

    [Fact]
    public async Task An_empty_sign_in_body_answers_invalid_credentials_without_a_cookie()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("empty-login@example.test");

        var response = await host.PostJsonAsync(IdentityRoutes.Login, "null");

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Null(CookieOf(response));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task An_empty_second_step_body_answers_invalid_token()
    {
        await using var host = await StartAsync();
        var (session, _, _) = await EnableAsync(host, "empty-second-step@example.test");
        await ChallengeAsync(host, session.Email);

        var response = await host.PostJsonAsync(IdentityRoutes.LoginTwoFactor, "null");

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.Null(CookieOf(response));
        Assert.Equal(0, (await UserAsync(host, session.UserId)).FailedLoginCount);
    }

    [Fact]
    public async Task An_account_disabled_between_the_two_steps_cannot_finish_the_sign_in()
    {
        await using var host = await StartAsync();
        var (session, setup, _) = await EnableAsync(host, "disabled-between@example.test");
        var challenge = await ChallengeAsync(host, session.Email);
        var admin = await host.SignInAdministratorAsync();
        var disable = await host.PostAsync(IdentityRoutes.UserDisable.Replace("{userId}", session.UserId.ToString(), StringComparison.Ordinal), null, admin.AccessToken);
        Assert.Equal(HttpStatusCode.OK, disable.StatusCode);
        host.Time.Advance(TimeSpan.FromSeconds(30));

        var response = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.AccountDisabled);
        Assert.Null(CookieOf(response));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(row => row.UserId == session.UserId && row.RevokedAt == null, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_lock_written_while_a_wrong_second_step_code_is_checked_answers_locked_out_and_counts_nothing_more()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var (session, _, _) = await EnableAsync(host, "locked-mid-step@example.test");
        var challenge = await ChallengeAsync(host, session.Email);
        var lockedUntil = host.Time.GetUtcNow().UtcDateTime.AddMinutes(15);
        // A parallel attempt locks the account after this step loaded it, while the code is being checked.
        hook.Arm(CommandHook.Updates("recovery_codes", "UsedAt"), () => LockAsync(host, session.UserId, lockedUntil));

        var response = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, UnknownRecoveryCode));

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);
        var user = await UserAsync(host, session.UserId);
        Assert.Equal(0, user.FailedLoginCount);
        Assert.Equal(lockedUntil, user.LockoutEndsAt);
    }

    [Fact]
    public async Task A_lock_written_while_the_right_password_is_accepted_refuses_the_session()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var registered = await host.RegisterAsync("locked-mid-login@example.test");
        var lockedUntil = host.Time.GetUtcNow().UtcDateTime.AddMinutes(15);
        // A parallel attempt locks the account after the password was checked, before the success resets the counter.
        hook.Arm(CommandHook.Updates("users", "LockoutEndsAt", "FailedLoginCount"), () => LockAsync(host, registered.Id, lockedUntil));

        var response = await host.LoginAsync("locked-mid-login@example.test");

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(response, HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);
        Assert.Null(CookieOf(response));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Equal(lockedUntil, (await UserAsync(host, registered.Id)).LockoutEndsAt);
    }

    [Fact]
    public async Task Two_second_steps_with_the_same_challenge_open_one_session_and_the_later_claim_answers_invalid_token()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var (session, setup, codes) = await EnableAsync(host, "double-step@example.test");
        var challenge = await ChallengeAsync(host, session.Email);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        HttpResponseMessage? first = null;
        // Another tab finishes the same sign-in with a recovery code after this one checked its code, before it uses the challenge.
        hook.Arm(
            CommandHook.Updates("user_tokens", "ConsumedAt"),
            async () => first = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, codes[0])));

        var second = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        Assert.Equal(1, hook.Fired);
        Assert.NotNull(first);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.NotNull(CookieOf(first));
        await AssertProblemAsync(second, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.Null(CookieOf(second));
        // The sign-in session of EnableAsync plus the one the first tab opened.
        Assert.Equal(2, await host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(row => row.UserId == session.UserId, TestContext.Current.CancellationToken)));
    }

    private static Task<int> LockAsync(IdentityTestHost host, Guid userId, DateTime until) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == userId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.LockoutEndsAt, until), TestContext.Current.CancellationToken));

    private static Task<LyraUser> UserAsync(IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(user => user.Id == userId, TestContext.Current.CancellationToken));
}
