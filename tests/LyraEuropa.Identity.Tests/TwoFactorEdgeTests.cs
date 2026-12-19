using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;

namespace LyraEuropa.Identity.Tests;

/// <summary>Authenticator edges: the feature turned off, steps out of order, empty bodies, odd codes and keys the ring cannot read.</summary>
public sealed class TwoFactorEdgeTests
{
    [Fact]
    public async Task With_the_feature_off_setup_and_enable_answer_feature_disabled_and_store_nothing()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.TwoFactor.Enabled = false });
        var session = await host.SignInAsync("feature-off@example.test");

        var setup = await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken);
        var enable = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest("123456", Password), session.AccessToken);

        await AssertProblemAsync(setup, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
        await AssertProblemAsync(enable, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
        var user = await UserAsync(host);
        Assert.Null(user.TwoFactorSecret);
        Assert.False(user.TwoFactorEnabled);
        Assert.Equal(0, user.FailedLoginCount);
    }

    [Fact]
    public async Task Enable_before_setup_is_refused_without_checking_the_password()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("enable-first@example.test");

        var enable = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest("123456", "not-the-password"), session.AccessToken);

        await AssertProblemAsync(enable, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        var user = await UserAsync(host);
        Assert.False(user.TwoFactorEnabled);
        Assert.Equal(0, user.FailedLoginCount);
    }

    [Fact]
    public async Task Once_on_setup_and_enable_are_refused_and_keep_the_secret_and_the_recovery_codes()
    {
        await using var host = await StartAsync();
        var (session, setup, codes) = await EnableAsync(host, "already-on@example.test");
        var secretBefore = (await UserAsync(host)).TwoFactorSecret;
        host.Time.Advance(TimeSpan.FromSeconds(30));

        var again = await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken);
        var reenable = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), session.AccessToken);

        await AssertProblemAsync(again, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(reenable, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Equal(secretBefore, (await UserAsync(host)).TwoFactorSecret);
        Assert.Equal(RecoveryCodes.Count, await UnusedRecoveryCodesAsync(host));
        Assert.Equal(HttpStatusCode.OK, (await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, session.Email), codes[0]))).StatusCode);
    }

    [Fact]
    public async Task Enable_with_an_empty_body_is_a_wrong_password_that_counts_and_leaves_the_authenticator_off()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("enable-null@example.test");
        await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));

        var response = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.TwoFactorEnable, "null", session.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        var user = await UserAsync(host);
        Assert.False(user.TwoFactorEnabled);
        Assert.Equal(1, user.FailedLoginCount);
    }

    [Fact]
    public async Task Disable_with_an_empty_body_is_a_wrong_password_that_counts_and_leaves_the_authenticator_on()
    {
        await using var host = await StartAsync();
        var (session, _, _) = await EnableAsync(host, "disable-null@example.test");

        var response = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.TwoFactorDisable, "null", session.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        var user = await UserAsync(host);
        Assert.True(user.TwoFactorEnabled);
        Assert.NotNull(user.TwoFactorSecret);
        Assert.Equal(1, user.FailedLoginCount);
    }

    [Theory]
    [InlineData("{\"twoFactorToken\":\"{token}\"}")]
    [InlineData("{\"twoFactorToken\":\"{token}\",\"code\":\"   \"}")]
    [InlineData("{\"twoFactorToken\":\"{token}\",\"code\":\"12345a\"}")]
    public async Task A_missing_blank_or_six_character_non_digit_code_is_refused_counted_and_uses_no_recovery_code(string body)
    {
        await using var host = await StartAsync();
        var (session, _, _) = await EnableAsync(host, "odd-code@example.test");
        var token = await ChallengeAsync(host, session.Email);

        var response = await host.PostJsonAsync(IdentityRoutes.LoginTwoFactor, body.Replace("{token}", token, StringComparison.Ordinal));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Null(CookieOf(response));
        Assert.Equal(1, (await UserAsync(host)).FailedLoginCount);
        Assert.Equal(RecoveryCodes.Count, await UnusedRecoveryCodesAsync(host));
    }

    [Fact]
    public async Task A_recovery_code_key_the_key_ring_cannot_read_refuses_the_recovery_codes_logs_no_secret_and_the_authenticator_still_works()
    {
        var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(new HostSettings { Services = services => services.AddSingleton<ILoggerProvider>(logs) });
        var (session, setup, codes) = await EnableAsync(host, "lost-key@example.test");
        // Protected by a key ring the host does not hold, as after a lost or replaced key ring.
        var foreign = new EphemeralDataProtectionProvider().CreateProtector("OmniEurope.Identity.RecoveryCodeKey.v1").Protect(Convert.ToBase64String(RecoveryCodes.CreateKey()));
        await host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(setters => setters.SetProperty(user => user.RecoveryCodeKey, foreign), TestContext.Current.CancellationToken));

        var recovery = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, session.Email), codes[0]));
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var totp = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, session.Email), CodeNow(host, setup)));

        await AssertProblemAsync(recovery, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Equal(HttpStatusCode.OK, totp.StatusCode);
        var error = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Contains("recovery code key", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, entry => codes.Any(code => entry.Message.Contains(code, StringComparison.Ordinal))
            || entry.Message.Contains(foreign, StringComparison.Ordinal));
        Assert.Equal(RecoveryCodes.Count, await UnusedRecoveryCodesAsync(host));
    }

    [Fact]
    public async Task A_sign_in_waiting_for_its_second_step_cannot_finish_once_an_administrator_reset_the_authenticator()
    {
        await using var host = await StartAsync();
        var (session, setup, codes) = await EnableAsync(host, "reset-pending@example.test");
        var first = await ChallengeAsync(host, session.Email);
        var second = await ChallengeAsync(host, session.Email);
        var admin = await host.SignInAdministratorAsync();
        var reset = await host.SendAsync(
            HttpMethod.Delete, IdentityRoutes.UserTwoFactor.Replace("{userId}", session.UserId.ToString(), StringComparison.Ordinal), null, admin.AccessToken);
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        host.Time.Advance(TimeSpan.FromSeconds(30));

        var withOldCode = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(first, CodeNow(host, setup)));
        var withRecoveryCode = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(second, codes[0]));

        await AssertProblemAsync(withOldCode, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        await AssertProblemAsync(withRecoveryCode, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Null(CookieOf(withOldCode));
        Assert.Null(CookieOf(withRecoveryCode));
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(row => row.UserId == session.UserId && row.RevokedAt == null, TestContext.Current.CancellationToken)));
    }

    private static Task<int> UnusedRecoveryCodesAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraRecoveryCode>().CountAsync(code => code.UsedAt == null, TestContext.Current.CancellationToken));

    private static Task<LyraUser> UserAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(user => !user.IsAdministrator, TestContext.Current.CancellationToken));
}
