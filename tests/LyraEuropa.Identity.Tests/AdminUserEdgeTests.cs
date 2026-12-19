namespace LyraEuropa.Identity.Tests;

/// <summary>User administration on an identifier that names nobody: answered 404, and nothing is written.</summary>
public sealed class AdminUserEdgeTests
{
    [Fact]
    public async Task Giving_the_administrator_flag_to_an_unknown_user_answers_not_found_and_promotes_nobody()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();
        await host.RegisterAsync("bystander@example.test");

        var response = await host.PostAsync(Route(IdentityRoutes.UserAdministrator, Guid.NewGuid()), null, admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal(1, await host.WithDbAsync(db => db.Set<LyraUser>().CountAsync(user => user.IsAdministrator, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Sending_a_reset_link_to_an_unknown_user_answers_not_found_and_sends_nothing()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = options => options.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var admin = await host.SignInAdministratorAsync();
        var sentBefore = host.Email!.Sent.Count;
        var tokensBefore = await TokenCountAsync(host);

        var response = await host.PostAsync(Route(IdentityRoutes.UserPasswordReset, Guid.NewGuid()), null, admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Equal(sentBefore, host.Email.Sent.Count);
        Assert.Equal(tokensBefore, await TokenCountAsync(host));
    }

    private static Task<int> TokenCountAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUserToken>().CountAsync(TestContext.Current.CancellationToken));

    private static string Route(string template, Guid userId) => template.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);
}
