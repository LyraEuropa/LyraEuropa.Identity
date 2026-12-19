using Microsoft.AspNetCore.Http;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Account plumbing on paths the HTTP flows rarely reach: a lock written by a parallel request after the user was loaded, a blank user
/// token, and confirmation required by configuration with a sender registered.
/// </summary>
public sealed class AccountInternalsEdgeTests
{
    [Fact]
    public async Task A_lock_written_after_the_user_was_loaded_refuses_both_a_wrong_and_a_right_password_and_counts_nothing()
    {
        await using var host = await StartAsync();
        var registered = await host.RegisterAsync("raced@example.test");
        await using var scope = host.App.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var hasher = services.GetRequiredService<IIdentityPasswordHasher>();
        var lockout = services.GetRequiredService<LockoutTracker>();
        var stale = await services.GetRequiredService<TestDbContext>().Set<LyraUser>().AsNoTracking()
            .SingleAsync(user => user.Id == registered.Id, TestContext.Current.CancellationToken);
        var lockedUntil = host.Time.GetUtcNow().UtcDateTime.AddMinutes(10);

        // A parallel request locks the row; the loaded entity still reads unlocked.
        await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == registered.Id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.LockoutEndsAt, lockedUntil).SetProperty(user => user.FailedLoginCount, 3), TestContext.Current.CancellationToken));

        var wrong = await PasswordChecks.VerifyAsync(hasher, lockout, stale, "not-the-password", TestContext.Current.CancellationToken);
        var right = await PasswordChecks.VerifyAsync(hasher, lockout, stale, Password, TestContext.Current.CancellationToken);

        Assert.False(lockout.IsLocked(stale));
        Assert.Equal(IdentityErrorCodes.LockedOut, wrong?.Code);
        Assert.Equal(IdentityErrorCodes.LockedOut, right?.Code);
        var row = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(user => user.Id == registered.Id, TestContext.Current.CancellationToken));
        Assert.Equal(3, row.FailedLoginCount);
        Assert.Equal(lockedUntil, row.LockoutEndsAt);
    }

    [Fact]
    public async Task On_an_unlocked_row_a_wrong_password_is_counted_and_a_right_one_resets_the_counter()
    {
        await using var host = await StartAsync();
        var registered = await host.RegisterAsync("plain@example.test");
        await using var scope = host.App.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var hasher = services.GetRequiredService<IIdentityPasswordHasher>();
        var lockout = services.GetRequiredService<LockoutTracker>();
        var user = await services.GetRequiredService<TestDbContext>().Set<LyraUser>().AsNoTracking()
            .SingleAsync(candidate => candidate.Id == registered.Id, TestContext.Current.CancellationToken);

        var wrong = await PasswordChecks.VerifyAsync(hasher, lockout, user, "not-the-password", TestContext.Current.CancellationToken);
        var countedAfterWrong = await FailedCountAsync(host, registered.Id);
        var right = await PasswordChecks.VerifyAsync(hasher, lockout, user, Password, TestContext.Current.CancellationToken);

        Assert.Equal(IdentityErrorCodes.InvalidCredentials, wrong?.Code);
        Assert.Equal(StatusCodes.Status400BadRequest, wrong?.Status);
        Assert.Equal(1, countedAfterWrong);
        Assert.Null(right);
        Assert.Equal(0, await FailedCountAsync(host, registered.Id));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task A_blank_user_token_finds_and_consumes_nothing(string? blank)
    {
        await using var host = await StartAsync();
        var registered = await host.RegisterAsync("token@example.test");
        await using var scope = host.App.Services.CreateAsyncScope();
        var tokens = scope.ServiceProvider.GetRequiredService<UserTokenService>();
        var issued = tokens.Issue(registered.Id, IdentityTokenPurpose.PasswordReset, TimeSpan.FromHours(1));
        await scope.ServiceProvider.GetRequiredService<IdentityDb>().SaveChangesAsync(TestContext.Current.CancellationToken);

        Assert.Null(await tokens.FindValidAsync(blank, IdentityTokenPurpose.PasswordReset, TestContext.Current.CancellationToken));
        Assert.Null(await tokens.ConsumeAsync(blank, IdentityTokenPurpose.PasswordReset, TestContext.Current.CancellationToken));
        Assert.Equal(registered.Id, await tokens.ConsumeAsync($" {issued} ", IdentityTokenPurpose.PasswordReset, TestContext.Current.CancellationToken));
        Assert.Null(await tokens.ConsumeAsync(issued, IdentityTokenPurpose.PasswordReset, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Confirmation_required_with_a_sender_starts_holds_new_accounts_until_confirmed_and_says_so()
    {
        await using var host = await StartAsync(new HostSettings { WithEmailSender = true, Identity = options => options.Email.ConfirmationMode = EmailConfirmationMode.Required });

        var features = await ReadAsync<IdentityFeatures>(await host.GetAsync(IdentityRoutes.Features));
        var registration = await host.PostAsync(IdentityRoutes.Register, new RegisterRequest("held@example.test", Password, "Held"));
        var login = await host.LoginAsync("held@example.test");

        Assert.True(features.EmailConfirmationRequired);
        Assert.Equal(HttpStatusCode.Accepted, registration.StatusCode);
        await AssertProblemAsync(login, HttpStatusCode.Forbidden, IdentityErrorCodes.EmailNotConfirmed);
        Assert.Single(host.Email!.Sent, sent => sent.Email == "held@example.test");
    }

    [Theory]
    [InlineData(EmailConfirmationMode.Required, false, true)]
    [InlineData(EmailConfirmationMode.Required, true, true)]
    [InlineData(EmailConfirmationMode.Automatic, false, false)]
    [InlineData(EmailConfirmationMode.Automatic, true, true)]
    [InlineData(EmailConfirmationMode.Optional, true, false)]
    public void Confirmation_is_required_by_the_mode_or_by_automatic_mode_with_a_sender(EmailConfirmationMode mode, bool sender, bool required)
    {
        Assert.Equal(required, IdentityFeatureState.IsConfirmationRequired(mode, sender));
    }

    private static Task<int> FailedCountAsync(IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().Where(user => user.Id == userId).Select(user => user.FailedLoginCount).SingleAsync(TestContext.Current.CancellationToken));
}
