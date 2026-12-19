namespace LyraEuropa.Identity.Tests;

public sealed class ChangePasswordTests
{
    private const string NewPassword = "another-long-password";

    [Fact]
    public async Task A_wrong_current_password_is_refused_without_looking_like_an_expired_session()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("change@example.test");

        var response = await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest("not-the-password", NewPassword), session.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("change@example.test")).StatusCode);
    }

    [Fact]
    public async Task Changing_the_password_keeps_the_current_session_and_closes_the_others()
    {
        await using var host = await StartAsync();
        var current = await host.SignInAsync("sessions@example.test");
        var other = await host.SignInAsync("sessions@example.test", register: false);

        var change = await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, NewPassword), current.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, current.AccessToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync(IdentityRoutes.Me, other.AccessToken)).StatusCode);
        await AssertProblemAsync(await host.LoginAsync("sessions@example.test"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("sessions@example.test", NewPassword)).StatusCode);
    }

    [Fact]
    public async Task Changing_the_password_ends_the_reset_links_sent_before()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var session = await host.SignInAsync("stale-link@example.test");
        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("stale-link@example.test"));
        var earlierLink = host.Email!.Last("reset", "stale-link@example.test");

        var change = await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, NewPassword), session.AccessToken);
        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(earlierLink.Token, "a-password-set-by-the-link"));

        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);
        await AssertProblemAsync(reset, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("stale-link@example.test", NewPassword)).StatusCode);
    }

    [Fact]
    public async Task A_weak_new_password_is_refused()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("weaknew@example.test");

        var response = await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, "tiny"), session.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
    }
}
