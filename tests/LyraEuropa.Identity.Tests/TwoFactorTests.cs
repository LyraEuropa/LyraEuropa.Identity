using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;

namespace LyraEuropa.Identity.Tests;

public sealed class TwoFactorTests
{
    [Theory]
    [InlineData(59, "94287082")]
    [InlineData(1111111109, "07081804")]
    [InlineData(1234567890, "89005924")]
    [InlineData(20000000000, "65353130")]
    public void The_algorithm_matches_the_rfc_6238_sha1_vectors(long unixSeconds, string expected)
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");

        var code = TotpAlgorithm.Compute(secret, unixSeconds / TotpAlgorithm.StepSeconds, digits: 8);

        Assert.Equal(expected, code);
    }

    [Fact]
    public void Base32_round_trips()
    {
        var data = Encoding.ASCII.GetBytes("12345678901234567890");

        var encoded = Base32.Encode(data);

        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", encoded);
        Assert.Equal(data, Base32.Decode(encoded));
    }

    [Fact]
    public void A_recovery_code_carries_80_bits_and_the_same_text_hashes_differently_for_two_users()
    {
        var code = RecoveryCodes.Create();
        var key = RecoveryCodes.CreateKey();
        var alice = Guid.NewGuid();
        var bob = Guid.NewGuid();

        var hash = RecoveryCodes.Hash(key, alice, code);

        Assert.Matches("^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){3}$", code);
        Assert.Equal(hash, RecoveryCodes.Hash(key, alice, code.ToLowerInvariant().Replace('-', ' ')));
        Assert.NotEqual(hash, RecoveryCodes.Hash(key, bob, code));
        Assert.NotEqual(hash, RecoveryCodes.Hash(RecoveryCodes.CreateKey(), alice, code));
        Assert.NotEqual(SecureTokens.Hash(RecoveryCodes.Normalize(code)), hash);
        Assert.Equal(64, hash.Length);
    }

    [Fact]
    public async Task Setup_returns_a_key_and_an_otpauth_uri_and_stores_the_secret_encrypted()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("setup@example.test");

        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));
        var stored = await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.TwoFactorSecret).SingleAsync(TestContext.Current.CancellationToken));

        Assert.StartsWith("otpauth://totp/LyraEuropa.Identity:setup%40example.test?secret=", setup.AuthenticatorUri, StringComparison.Ordinal);
        Assert.Contains("&digits=6&period=30", setup.AuthenticatorUri, StringComparison.Ordinal);
        Assert.Equal(20, Secret(setup).Length);
        Assert.NotNull(stored);
        Assert.DoesNotContain(setup.SharedKey.Replace(" ", string.Empty, StringComparison.Ordinal), stored, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Enable_needs_a_right_code_and_returns_ten_recovery_codes()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("enable@example.test");
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));

        var wrong = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest("000000", Password), session.AccessToken);
        var right = await ReadAsync<RecoveryCodesResponse>(
            await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), session.AccessToken));
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));

        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Equal(10, right.Codes.Count);
        Assert.Equal(10, right.Codes.Distinct().Count());
        Assert.True(me.TwoFactorEnabled);
    }

    [Fact]
    public async Task Enabling_without_the_current_password_or_with_a_wrong_one_is_refused_and_counts_toward_the_lockout()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("guarded@example.test");
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));

        var missing = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new { Code = CodeNow(host, setup) }, session.AccessToken);
        var wrong = await host.PostAsync(IdentityRoutes.TwoFactorEnable, new { Code = CodeNow(host, setup), CurrentPassword = "not-the-password" }, session.AccessToken);
        var me = await ReadAsync<UserProfile>(await host.GetAsync(IdentityRoutes.Me, session.AccessToken));
        var failures = await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.FailedLoginCount).SingleAsync(TestContext.Current.CancellationToken));

        await AssertProblemAsync(missing, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.False(me.TwoFactorEnabled);
        Assert.Equal(2, failures);
    }

    [Fact]
    public async Task Sign_in_asks_for_the_code_and_refuses_a_wrong_one_and_a_replayed_step()
    {
        await using var host = await StartAsync();
        var (_, setup, _) = await EnableAsync(host, "login@example.test");

        var step = await host.LoginAsync("login@example.test");
        var challenge = await ReadAsync<LoginResult>(step);
        var wrong = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, "123456"));
        var replayed = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, CodeNow(host, setup)));

        Assert.True(challenge.RequiresTwoFactor);
        Assert.Null(challenge.AccessToken);
        Assert.Null(CookieOf(step));
        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        await AssertProblemAsync(replayed, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);

        host.Time.Advance(TimeSpan.FromSeconds(30));
        var accepted = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, CodeNow(host, setup)));
        var result = await ReadAsync<LoginResult>(accepted);
        var tokenReused = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge.TwoFactorToken!, CodeNow(host, setup)));

        Assert.False(result.RequiresTwoFactor);
        Assert.NotNull(CookieOf(accepted));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, result.AccessToken)).StatusCode);
        await AssertProblemAsync(tokenReused, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task The_same_code_cannot_open_a_second_session()
    {
        await using var host = await StartAsync();
        var (_, setup, _) = await EnableAsync(host, "twice@example.test");
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var code = CodeNow(host, setup);

        var first = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "twice@example.test"), code));
        var second = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "twice@example.test"), code));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        await AssertProblemAsync(second, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
    }

    [Fact]
    public async Task A_recovery_code_works_once()
    {
        await using var host = await StartAsync();
        var (_, _, codes) = await EnableAsync(host, "recovery@example.test");

        var first = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "recovery@example.test"), codes[3].ToLowerInvariant()));
        var second = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "recovery@example.test"), codes[3]));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        await AssertProblemAsync(second, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Equal(9, await host.WithDbAsync(db => db.Set<LyraRecoveryCode>().CountAsync(code => code.UsedAt == null, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task The_challenge_token_expires()
    {
        await using var host = await StartAsync();
        var (_, setup, _) = await EnableAsync(host, "slow@example.test");
        var challenge = await ChallengeAsync(host, "slow@example.test");

        host.Time.Advance(TimeSpan.FromMinutes(6));
        var response = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task A_sign_in_started_before_a_password_change_cannot_finish_after_it()
    {
        await using var host = await StartAsync();
        var (_, setup, _) = await EnableAsync(host, "changed@example.test");
        var owner = await SignInWithCodeAsync(host, "changed@example.test", setup);
        // Someone who knows the old password passed the first step and waits for a code.
        var pending = await ChallengeAsync(host, "changed@example.test");

        var changed = await host.PostAsync(IdentityRoutes.ChangePassword, new ChangePasswordRequest(Password, "a-brand-new-password"), owner);
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var finished = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(pending, CodeNow(host, setup)));

        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);
        await AssertProblemAsync(finished, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.Null(CookieOf(finished));
    }

    [Fact]
    public async Task A_sign_in_started_before_a_password_reset_cannot_finish_after_it()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = o => o.Email.ConfirmationMode = EmailConfirmationMode.Optional });
        var (_, setup, _) = await EnableAsync(host, "reset2fa@example.test");
        var pending = await ChallengeAsync(host, "reset2fa@example.test");

        await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("reset2fa@example.test"));
        var reset = await host.PostAsync(
            IdentityRoutes.ResetPassword, new ResetPasswordRequest(host.Email!.Last("reset", "reset2fa@example.test").Token, "a-brand-new-password"));
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var finished = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(pending, CodeNow(host, setup)));

        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        await AssertProblemAsync(finished, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken);
        Assert.Null(CookieOf(finished));
    }

    [Fact]
    public async Task Wrong_codes_count_toward_the_lockout()
    {
        await using var host = await StartAsync();
        var (_, setup, _) = await EnableAsync(host, "brute@example.test");
        var challenge = await ChallengeAsync(host, "brute@example.test");

        for (var attempt = 0; attempt < 5; attempt++)
        {
            await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, "999999"));
        }

        host.Time.Advance(TimeSpan.FromSeconds(30));
        var locked = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(challenge, CodeNow(host, setup)));

        await AssertProblemAsync(locked, HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);
    }

    [Fact]
    public async Task Recovery_codes_are_stored_with_a_keyed_hash_and_an_encrypted_key()
    {
        await using var host = await StartAsync();
        var (_, _, codes) = await EnableAsync(host, "keyed@example.test");

        var user = await host.WithDbAsync(db => db.Set<LyraUser>().SingleAsync(TestContext.Current.CancellationToken));
        var hashes = await host.WithDbAsync(db => db.Set<LyraRecoveryCode>().Select(code => code.CodeHash).ToListAsync(TestContext.Current.CancellationToken));

        Assert.NotNull(user.RecoveryCodeKey);
        Assert.Equal(10, hashes.Distinct().Count());
        Assert.All(codes, code => Assert.DoesNotContain(SecureTokens.Hash(RecoveryCodes.Normalize(code)), hashes));
        Assert.All(codes, code => Assert.Equal(19, code.Length));
    }

    [Fact]
    public async Task An_administrator_turns_off_the_authenticator_of_a_user_and_closes_the_user_sessions()
    {
        await using var host = await StartAsync();
        var (_, setup, codes) = await EnableAsync(host, "lost@example.test");
        var session = await SignInWithCodeAsync(host, "lost@example.test", setup);
        var admin = await host.SignInAdministratorAsync();
        var userId = await UserIdAsync(host, "lost@example.test");

        var reset = await host.SendAsync(HttpMethod.Delete, UserTwoFactor(userId), null, admin.AccessToken);
        var summary = await ReadAsync<UserSummary>(reset);
        var me = await host.GetAsync(IdentityRoutes.Me, session);
        var login = await ReadAsync<LoginResult>(await host.LoginAsync("lost@example.test"));
        var user = await host.WithDbAsync(db => db.Set<LyraUser>().SingleAsync(candidate => candidate.Id == userId, TestContext.Current.CancellationToken));

        Assert.False(summary.TwoFactorEnabled);
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        Assert.False(login.RequiresTwoFactor);
        Assert.NotNull(login.AccessToken);
        Assert.Null(user.TwoFactorSecret);
        Assert.Null(user.RecoveryCodeKey);
        Assert.NotEmpty(codes);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraRecoveryCode>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Only_an_administrator_resets_an_authenticator_and_never_their_own()
    {
        await using var host = await StartAsync();
        await EnableAsync(host, "victim@example.test");
        var victimId = await UserIdAsync(host, "victim@example.test");
        var plain = await host.SignInAsync("plain@example.test");
        var admin = await host.SignInAdministratorAsync();

        var byPlain = await host.SendAsync(HttpMethod.Delete, UserTwoFactor(victimId), null, plain.AccessToken);
        var anonymous = await host.SendAsync(HttpMethod.Delete, UserTwoFactor(victimId));
        var own = await host.SendAsync(HttpMethod.Delete, UserTwoFactor(admin.UserId), null, admin.AccessToken);
        var unknown = await host.SendAsync(HttpMethod.Delete, UserTwoFactor(Guid.NewGuid()), null, admin.AccessToken);

        await AssertProblemAsync(byPlain, HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        await AssertProblemAsync(own, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(unknown, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.True(await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == victimId).Select(user => user.TwoFactorEnabled)
            .SingleAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Disabling_needs_the_password()
    {
        await using var host = await StartAsync();
        var (_, setup, _) = await EnableAsync(host, "off@example.test");
        var session = await SignInWithCodeAsync(host, "off@example.test", setup);

        var wrong = await host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest("not-the-password"), session);
        var right = await host.PostAsync(IdentityRoutes.TwoFactorDisable, new TwoFactorDisableRequest(Password), session);
        var login = await ReadAsync<LoginResult>(await host.LoginAsync("off@example.test"));

        await AssertProblemAsync(wrong, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials);
        Assert.Equal(HttpStatusCode.NoContent, right.StatusCode);
        Assert.False(login.RequiresTwoFactor);
        Assert.NotNull(login.AccessToken);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraRecoveryCode>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_secret_the_key_ring_cannot_read_answers_an_invalid_code_and_a_recovery_code_still_signs_in()
    {
        var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(new HostSettings { Services = services => services.AddSingleton<ILoggerProvider>(logs) });
        var (_, setup, codes) = await EnableAsync(host, "rotated@example.test");
        var sharedKey = setup.SharedKey.Replace(" ", string.Empty, StringComparison.Ordinal);

        // Protected by a key ring the host does not hold, as after a lost or replaced key ring.
        var foreign = new EphemeralDataProtectionProvider().CreateProtector("OmniEurope.Identity.TwoFactorSecret.v1").Protect(sharedKey);
        await host.WithDbAsync(async db =>
        {
            var user = await db.Set<LyraUser>().SingleAsync(candidate => candidate.Email == "rotated@example.test", TestContext.Current.CancellationToken);
            user.TwoFactorSecret = foreign;
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var code = CodeNow(host, setup);

        var totp = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "rotated@example.test"), code));
        var recovery = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, "rotated@example.test"), codes[0]));

        await AssertProblemAsync(totp, HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode);
        Assert.Equal(HttpStatusCode.OK, recovery.StatusCode);
        var error = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Contains("authenticator secret", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Entries, entry => entry.Message.Contains(sharedKey, StringComparison.Ordinal)
            || entry.Message.Contains(code, StringComparison.Ordinal) || entry.Message.Contains(foreign, StringComparison.Ordinal));
    }

    private static async Task<string> SignInWithCodeAsync(IdentityTestHost host, string email, TwoFactorSetupResponse setup)
    {
        host.Time.Advance(TimeSpan.FromSeconds(30));
        var response = await host.PostAsync(IdentityRoutes.LoginTwoFactor, new TwoFactorLoginRequest(await ChallengeAsync(host, email), CodeNow(host, setup)));
        return (await ReadAsync<LoginResult>(response)).AccessToken!;
    }

    private static Task<Guid> UserIdAsync(IdentityTestHost host, string email) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Email == email).Select(user => user.Id).SingleAsync(TestContext.Current.CancellationToken));

    private static string UserTwoFactor(Guid userId) => IdentityRoutes.UserTwoFactor.Replace("{userId}", userId.ToString(), StringComparison.Ordinal);

    private static byte[] Secret(TwoFactorSetupResponse setup) => Base32.Decode(setup.SharedKey);
}
