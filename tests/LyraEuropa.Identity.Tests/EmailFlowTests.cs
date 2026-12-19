namespace LyraEuropa.Identity.Tests;

public sealed class EmailFlowTests
{
    private const string NewPassword = "a-brand-new-password";

    [Fact]
    public async Task Forgot_password_answers_202_for_an_unknown_address_and_sends_nothing()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });

        var response = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("ghost@example.test"));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Empty(host.Email!.Sent);
    }

    [Fact]
    public async Task Forgot_password_answers_202_without_an_email_sender()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("nosender@example.test");

        var response = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("nosender@example.test"));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(0, await host.WithDbAsync(db => Task.FromResult(db.Set<Data.LyraUserToken>().Count())));
    }

    [Fact]
    public async Task A_reset_link_works_once_and_closes_every_session()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var session = await host.SignInAsync("reset@example.test");

        var forgot = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("RESET@example.test"));
        var email = host.Email!.Last("reset", "reset@example.test");
        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(email.Token, NewPassword));
        var again = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(email.Token, "yet-another-password"));

        Assert.Equal(HttpStatusCode.Accepted, forgot.StatusCode);
        Assert.StartsWith($"{PublicBaseUrl}/account/reset-password?token=", email.Link, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        await AssertProblemAsync(again, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        await AssertProblemAsync(await host.LoginAsync("reset@example.test"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("reset@example.test", NewPassword)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(IdentityRoutes.Me, session.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.RefreshAsync(session.Cookie)).StatusCode);
    }

    [Fact]
    public async Task A_reset_link_expires_after_one_hour()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        await host.RegisterAsync("late@example.test");
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("late@example.test"));
        var token = host.Email!.Last("reset", "late@example.test").Token;

        host.Time.Advance(TimeSpan.FromMinutes(61));
        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));

        await AssertProblemAsync(reset, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task A_reset_with_a_weak_password_keeps_the_link_usable()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        await host.RegisterAsync("weak@example.test");
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("weak@example.test"));
        var token = host.Email!.Last("reset", "weak@example.test").Token;

        var weak = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, "short"));
        var strong = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(token, NewPassword));

        await AssertProblemAsync(weak, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
        Assert.Equal(HttpStatusCode.NoContent, strong.StatusCode);
    }

    [Fact]
    public async Task Required_confirmation_blocks_sign_in_until_the_link_is_used_once()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("confirm@example.test");
        var email = host.Email!.Last("confirm", "confirm@example.test");

        var before = await host.LoginAsync("confirm@example.test");
        var confirm = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(email.Token, Password));
        var reuse = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(email.Token, Password));
        var after = await host.SignInAsync("confirm@example.test", register: false);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, after.AccessToken));

        Assert.StartsWith($"{PublicBaseUrl}/account/confirm-email?token=", email.Link, StringComparison.Ordinal);
        await AssertProblemAsync(before, HttpStatusCode.Forbidden, IdentityErrorCodes.EmailNotConfirmed);
        Assert.Null(CookieOf(before));
        Assert.Equal(HttpStatusCode.NoContent, confirm.StatusCode);
        await AssertProblemAsync(reuse, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.True(me.EmailConfirmed);
    }

    [Fact]
    public async Task A_confirmation_link_does_not_confirm_an_address_someone_else_registered_without_that_account_password()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.BootstrapAdministrators.Add("victim@example.test") });
        // Someone registers the victim's address with a password of their own; the victim receives the link and uses it.
        await host.RegisterAsync("victim@example.test", "attacker-chosen-password");
        var token = host.Email!.Last("confirm", "victim@example.test").Token;

        var withVictimPassword = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, "victim-own-password"));
        var withoutPassword = await host.PostAsync(IdentityRoutes.ConfirmEmail, new { Token = token });
        var stored = await host.WithDbAsync(db => db.Set<Data.LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));
        var attackerLogin = await host.LoginAsync("victim@example.test", "attacker-chosen-password");

        await AssertProblemAsync(withVictimPassword, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        await AssertProblemAsync(withoutPassword, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.False(stored.EmailConfirmed);
        Assert.False(stored.IsAdministrator);
        Assert.Null(stored.BootstrapAppliedAt);
        await AssertProblemAsync(attackerLogin, HttpStatusCode.Forbidden, IdentityErrorCodes.EmailNotConfirmed);
    }

    [Fact]
    public async Task A_refused_password_keeps_the_confirmation_link_usable_with_the_account_password()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("retry@example.test");
        var token = host.Email!.Last("confirm", "retry@example.test").Token;

        var wrong = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, "not-the-password"));
        var right = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password));
        var stored = await host.WithDbAsync(db => db.Set<Data.LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));

        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.NoContent, right.StatusCode);
        Assert.True(stored.EmailConfirmed);
        Assert.Equal(0, stored.FailedLoginCount);
    }

    [Fact]
    public async Task Wrong_passwords_on_the_confirmation_count_toward_the_lockout()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Lockout.MaxFailedAttempts = 3 });
        await host.RegisterAsync("guess@example.test");
        var token = host.Email!.Last("confirm", "guess@example.test").Token;

        var wrong = new List<HttpResponseMessage>();
        for (var attempt = 0; attempt < 3; attempt++)
        {
            wrong.Add(await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, $"guess-number-{attempt}")));
        }

        var right = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password));
        var stored = await host.WithDbAsync(db => db.Set<Data.LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));

        foreach (var response in wrong)
        {
            await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        }

        await AssertProblemAsync(right, HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);
        Assert.False(stored.EmailConfirmed);
        Assert.Equal(3, stored.FailedLoginCount);
        Assert.True(stored.LockoutEndsAt > host.Time.GetUtcNow().UtcDateTime);
    }

    [Fact]
    public async Task Email_not_confirmed_is_only_told_after_the_right_password()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("secret@example.test");

        var wrong = await host.LoginAsync("secret@example.test", "not-the-password");

        await AssertProblemAsync(wrong, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
    }

    [Fact]
    public async Task Resend_confirmation_sends_a_new_link_only_to_an_unconfirmed_account()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("resend@example.test");

        var unknown = await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest("unknown@example.test"));
        var known = await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest("resend@example.test"));

        Assert.Equal(HttpStatusCode.Accepted, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, known.StatusCode);
        Assert.Equal(2, host.Email!.Sent.Count(sent => sent.Email == "resend@example.test" && sent.Kind == "confirm"));
        Assert.DoesNotContain(host.Email.Sent, sent => sent.Email == "unknown@example.test");
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Resend_confirmation_answers_202_and_sends_nothing_to_a_confirmed_or_disabled_account(bool confirmed, bool disabled)
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        var user = await host.RegisterAsync("settled@example.test");
        await host.WithDbAsync(db => db.Set<Data.LyraUser>().Where(row => row.Id == user.Id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.EmailConfirmed, confirmed).SetProperty(row => row.IsDisabled, disabled),
                TestContext.Current.CancellationToken));
        var sentBefore = host.Email!.Sent.Count;

        var response = await host.PostAsync(IdentityRoutes.ResendConfirmation, new ResendConfirmationRequest("settled@example.test"));

        await host.AssertAcceptedSilentlyAsync(response, sentBefore);
    }

    [Fact]
    public async Task Optional_confirmation_sends_the_link_but_lets_the_user_sign_in()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        await host.RegisterAsync("optional@example.test");

        var login = await host.LoginAsync("optional@example.test");

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Single(host.Email!.Sent, sent => sent.Kind == "confirm");
    }
}
