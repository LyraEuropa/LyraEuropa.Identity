namespace LyraEuropa.Identity.Tests;

/// <summary>When the address must be confirmed, registering never tells whether the address already has an account.</summary>
public sealed class RegistrationPrivacyTests
{
    private const string OtherPassword = "another-long-password";
    private const string NewPassword = "a-brand-new-password";

    [Fact]
    public async Task A_new_and_a_known_address_get_the_same_202_answer_with_no_body()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });

        var fresh = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("alice@example.test", Password, "Alice"));
        var known = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("ALICE@example.test", OtherPassword, "Someone"));

        Assert.Equal(HttpStatusCode.Accepted, fresh.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, known.StatusCode);
        Assert.Equal(await DescribeAsync(fresh), await DescribeAsync(known));
        Assert.Empty(await fresh.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.False(fresh.Headers.Contains("Location"));
    }

    [Fact]
    public async Task A_known_address_creates_nothing_and_its_owner_gets_a_reset_link_instead_of_a_confirmation()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("owner@example.test", displayName: "Owner");
        var before = await StoredAsync(host);

        var known = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("Owner@Example.test", OtherPassword, "Intruder"));
        var after = await StoredAsync(host);

        Assert.Equal(HttpStatusCode.Accepted, known.StatusCode);
        var stored = Assert.Single(after);
        Assert.Equal(before.Single().Id, stored.Id);
        Assert.Equal("Owner", stored.DisplayName);
        Assert.Equal(before.Single().PasswordHash, stored.PasswordHash);
        Assert.Single(host.Email!.Sent, sent => sent.Kind == "confirm");
        var reset = Assert.Single(host.Email.Sent, sent => sent.Kind == "reset");
        Assert.Equal("owner@example.test", reset.Email);
        Assert.StartsWith($"{PublicBaseUrl}/account/reset-password?token=", reset.Link, StringComparison.Ordinal);
        await AssertProblemAsync(await host.LoginAsync("owner@example.test", OtherPassword), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
    }

    [Fact]
    public async Task The_owner_of_the_mailbox_takes_back_an_account_someone_else_registered_with_the_address()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("victim@example.test", "impostor-password", "Impostor");

        await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("victim@example.test", OtherPassword, "Owner"));
        var reset = await host.PostAsync(IdentityRoutes.ResetPassword, new ResetPasswordRequest(host.Email!.Last("reset", "victim@example.test").Token, NewPassword));
        var session = await host.SignInAsync("victim@example.test", register: false, password: NewPassword);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        Assert.True(me.EmailConfirmed);
        await AssertProblemAsync(await host.LoginAsync("victim@example.test", "impostor-password"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
    }

    [Fact]
    public async Task A_disabled_account_gets_the_same_answer_and_no_mail()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("off@example.test");
        await host.WithDbAsync(async db =>
        {
            var user = await db.Set<LyraUser>().SingleAsync(TestContext.Current.CancellationToken);
            user.IsDisabled = true;
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });
        var fresh = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("new@example.test", Password, "New"));
        var sentBefore = host.Email!.Sent.Count;

        var known = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("off@example.test", OtherPassword, "Again"));

        Assert.Equal(await DescribeAsync(fresh), await DescribeAsync(known));
        Assert.Equal(sentBefore, host.Email.Sent.Count);
        Assert.Equal(2, (await StoredAsync(host)).Count);
    }

    [Fact]
    public async Task Validation_errors_stay_as_they_are_for_a_known_address()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true });
        await host.RegisterAsync("valid@example.test");

        var weak = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("valid@example.test", "short", "Valid"));

        await AssertProblemAsync(weak, HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword);
        Assert.DoesNotContain(host.Email!.Sent, sent => sent.Kind == "reset");
    }

    [Fact]
    public async Task Without_required_confirmation_a_known_address_is_still_refused_with_email_taken()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var created = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("open@example.test", Password, "Open"));

        var again = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("open@example.test", OtherPassword, "Again"));

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal("open@example.test", (await ReadAsync<UserProfile>(created)).Email);
        await AssertProblemAsync(again, HttpStatusCode.Conflict, IdentityErrorCodes.EmailTaken);
        Assert.DoesNotContain(host.Email!.Sent, sent => sent.Kind == "reset");
        Assert.Single(await StoredAsync(host));
    }

    private static Task<List<LyraUser>> StoredAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().ToListAsync(TestContext.Current.CancellationToken));

    // Everything a caller can observe: status, every header and the body.
    private static async Task<string> DescribeAsync(HttpResponseMessage response)
    {
        var headers = response.Headers.Concat(response.Content.Headers)
            .Select(header => $"{header.Key}: {string.Join(",", header.Value)}")
            .Order(StringComparer.Ordinal);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return $"{(int)response.StatusCode}\n{string.Join("\n", headers)}\n{body}";
    }
}
