using System.Text.Json;

namespace LyraEuropa.Identity.Tests;

public sealed class LockoutTests
{
    [Fact]
    public async Task Five_failures_lock_the_account_even_for_the_right_password_until_the_duration_ends()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("lock@example.test");

        for (var attempt = 0; attempt < 5; attempt++)
        {
            await AssertProblemAsync(await host.LoginAsync("lock@example.test", "wrong-password!"), HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
        }

        await AssertProblemAsync(await host.LoginAsync("lock@example.test"), HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);

        host.Time.Advance(TimeSpan.FromMinutes(14));
        await AssertProblemAsync(await host.LoginAsync("lock@example.test"), HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);

        host.Time.Advance(TimeSpan.FromMinutes(2));
        var unlocked = await host.LoginAsync("lock@example.test");
        Assert.Equal(HttpStatusCode.OK, unlocked.StatusCode);
        var user = await host.WithDbAsync(db => db.Set<LyraUser>().SingleAsync(TestContext.Current.CancellationToken));
        Assert.Equal(0, user.FailedLoginCount);
        Assert.Null(user.LockoutEndsAt);
    }

    [Fact]
    public async Task Parallel_wrong_passwords_get_no_more_tries_than_the_limit_and_the_right_one_is_then_refused()
    {
        await using var host = await StartAsync(new HostSettings { ConnectionPerContext = true, Identity = options => options.Lockout.MaxFailedAttempts = 3 });
        await host.RegisterAsync("burst@example.test");

        var answers = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(() => host.LoginAsync("burst@example.test", "wrong-password!"))));
        var codes = await Task.WhenAll(answers.Select(CodeOfAsync));
        var right = await host.LoginAsync("burst@example.test");
        var user = await host.WithDbAsync(db => db.Set<LyraUser>().AsNoTracking().SingleAsync(TestContext.Current.CancellationToken));

        Assert.Equal(3, codes.Count(code => code == IdentityErrorCodes.InvalidCredentials));
        Assert.Equal(7, codes.Count(code => code == IdentityErrorCodes.LockedOut));
        Assert.True(user.LockoutEndsAt > host.Time.GetUtcNow().UtcDateTime);
        await AssertProblemAsync(right, HttpStatusCode.Forbidden, IdentityErrorCodes.LockedOut);
        Assert.Null(CookieOf(right));
    }

    [Fact]
    public async Task A_lock_written_after_the_account_was_loaded_still_refuses_the_right_password()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Lockout.MaxFailedAttempts = 3 });
        await host.RegisterAsync("stale@example.test");
        await using var scope = host.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<Internal.IdentityDb>();
        var tracker = scope.ServiceProvider.GetRequiredService<Internal.LockoutTracker>();
        var loaded = await db.Users.SingleAsync(TestContext.Current.CancellationToken);

        var counted = new List<bool>();
        for (var attempt = 0; attempt < 4; attempt++)
        {
            counted.Add(await tracker.RecordFailureAsync(loaded.Id, TestContext.Current.CancellationToken));
        }

        var reset = await tracker.TryResetAsync(loaded.Id, TestContext.Current.CancellationToken);

        Assert.False(tracker.IsLocked(loaded));
        Assert.Equal([true, true, true, false], counted);
        Assert.False(reset);
    }

    [Fact]
    public async Task A_success_resets_the_failure_count()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Lockout.MaxFailedAttempts = 3 });
        await host.RegisterAsync("reset@example.test");

        await host.LoginAsync("reset@example.test", "wrong-password!");
        await host.LoginAsync("reset@example.test", "wrong-password!");
        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("reset@example.test")).StatusCode);
        await host.LoginAsync("reset@example.test", "wrong-password!");
        await host.LoginAsync("reset@example.test", "wrong-password!");

        Assert.Equal(HttpStatusCode.OK, (await host.LoginAsync("reset@example.test")).StatusCode);
    }

    private static async Task<string> CodeOfAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        return document.RootElement.GetProperty("code").GetString()!;
    }
}
