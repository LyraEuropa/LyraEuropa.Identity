namespace LyraEuropa.Identity.Tests;

/// <summary>Reset and confirmation edges: empty bodies, malformed addresses and two confirmations of the same link at once.</summary>
public sealed class EmailFlowEdgeTests
{
    [Theory]
    [InlineData(IdentityRoutes.ForgotPassword, "null")]
    [InlineData(IdentityRoutes.ForgotPassword, "{\"email\":\"not-an-address\"}")]
    [InlineData(IdentityRoutes.ResendConfirmation, "null")]
    [InlineData(IdentityRoutes.ResendConfirmation, "{\"email\":\"not-an-address\"}")]
    public async Task An_empty_body_or_a_malformed_address_gets_the_usual_202_and_sends_nothing(string route, string body)
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("someone@example.test");
        var sentBefore = host.Email!.Sent.Count;

        var response = await host.PostJsonAsync(route, body);

        await host.AssertAcceptedSilentlyAsync(response, sentBefore);
    }

    [Fact]
    public async Task A_reset_with_an_empty_body_is_refused_as_a_weak_password_and_changes_nothing()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("reset-null@example.test");
        var hashBefore = await PasswordHashAsync(host);

        var response = await host.PostJsonAsync(IdentityRoutes.ResetPassword, "null");

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
        Assert.Equal(hashBefore, await PasswordHashAsync(host));
    }

    [Fact]
    public async Task A_confirmation_with_an_empty_body_answers_invalid_token_and_confirms_nothing()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("confirm-null@example.test");

        var response = await host.PostJsonAsync(IdentityRoutes.ConfirmEmail, "null");

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.False(await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.EmailConfirmed).SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Two_confirmations_of_the_same_link_at_once_confirm_once_and_the_later_claim_answers_invalid_token()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Services = hook.Register });
        await host.RegisterAsync("double-confirm@example.test");
        var token = host.Email!.Last("confirm", "double-confirm@example.test").Token;
        HttpResponseMessage? first = null;
        // A second click on the link passes the password check and uses the link after this one checked the password, before it uses the link.
        hook.Arm(
            CommandHook.Updates("user_tokens", "ConsumedAt"),
            async () => first = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password)));

        var second = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(token, Password));

        Assert.Equal(1, hook.Fired);
        Assert.NotNull(first);
        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        await AssertProblemAsync(second, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.True(await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.EmailConfirmed).SingleAsync(TestContext.Current.CancellationToken)));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraUserToken>().CountAsync(row => row.ConsumedAt == null, TestContext.Current.CancellationToken)));
    }

    private static Task<string?> PasswordHashAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.PasswordHash).SingleAsync(TestContext.Current.CancellationToken));
}
