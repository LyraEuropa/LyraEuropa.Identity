namespace LyraEuropa.Identity.Tests;

/// <summary>Refresh and logout edges: unknown cookies, accounts changed by the application, and exchanges that interleave.</summary>
public sealed class SessionRotationEdgeTests
{
    [Fact]
    public async Task A_cookie_the_server_never_issued_answers_session_expired_and_clears_the_cookie()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("unknown-cookie@example.test");

        var response = await host.RefreshAsync(SecureTokens.Create());

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.Null(await host.SessionRevokedAtAsync());
        Assert.Equal(HttpStatusCode.OK, (await host.RefreshAsync(session.Cookie)).StatusCode);
    }

    [Fact]
    public async Task Logout_without_a_cookie_clears_the_cookie_and_closes_no_session()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("no-cookie-logout@example.test");

        var response = await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, guard: true);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.Null(await host.SessionRevokedAtAsync());
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, session.AccessToken)).StatusCode);
    }

    [Fact]
    public async Task An_account_the_application_disabled_in_the_database_cannot_refresh_and_its_session_is_revoked()
    {
        await using var host = await StartAsync();
        var session = await host.SignInAsync("disabled-in-db@example.test");
        // The application flips the flag itself, without the administration route that also closes the sessions.
        await host.WithDbAsync(db => db.Set<LyraUser>().ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.IsDisabled, true), TestContext.Current.CancellationToken));

        var response = await host.RefreshAsync(session.Cookie);

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.NotNull(await host.SessionRevokedAtAsync());
        Assert.Empty(await LiveRefreshTokenHashesAsync(host));
    }

    [Fact]
    public async Task An_account_deleted_while_its_refresh_runs_answers_session_expired_and_issues_nothing()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("deleted-mid-refresh@example.test");
        // The application deletes the account after the refresh found the session, before it loads the user.
        hook.Arm(CommandHook.Selects("users"), () => host.WithDbAsync(db => db.Set<LyraUser>().ExecuteDeleteAsync(TestContext.Current.CancellationToken)));

        var response = await host.RefreshAsync(session.Cookie);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(response)!.Value);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_refresh_that_loses_the_exchange_to_a_concurrent_one_gets_only_an_access_token_and_leaves_the_cookie_to_the_winner()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("lost-exchange@example.test");
        HttpResponseMessage? winner = null;
        // A second tab presents the same cookie and exchanges it after this request saved its successor, before it claims the token.
        hook.Arm(CommandHook.Updates("refresh_tokens", "UsedAt", "ReplacedByTokenId"), async () => winner = await host.RefreshAsync(session.Cookie));

        var loser = await host.RefreshAsync(session.Cookie);

        Assert.Equal(1, hook.Fired);
        // The successor the loser saved was never handed out: it is deleted and the winner's token is the only live one.
        await AssertOnlyTheWinnersTokenLivesAsync(host, winner, loser, tokenRows: 2);
    }

    [Fact]
    public async Task A_retry_within_the_grace_while_the_holder_uses_the_successor_revokes_the_session()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("copied-retry@example.test");
        var successor = CookieOf(await host.RefreshAsync(session.Cookie))!.Value;
        host.Time.Advance(TimeSpan.FromSeconds(5));
        HttpResponseMessage? holder = null;
        // The holder of the successor uses it after the retry moved the exchanged token, before the retry withdraws that successor.
        hook.Arm(CommandHook.Updates("refresh_tokens", "UsedAt"), async () => holder = await host.RefreshAsync(successor));

        var retry = await host.RefreshAsync(session.Cookie);

        Assert.Equal(1, hook.Fired);
        await AssertProblemAsync(retry, HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
        Assert.Equal(string.Empty, CookieOf(retry)!.Value);
        Assert.NotNull(await host.SessionRevokedAtAsync());
        Assert.NotNull(holder);
        Assert.Equal(HttpStatusCode.OK, holder.StatusCode);
        // The retry's replacement was never handed out; the holder's new token dies with the session.
        Assert.Equal(3, await host.WithDbAsync(db => db.Set<LyraRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
        await AssertProblemAsync(await host.RefreshAsync(CookieOf(holder)!.Value), HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired);
    }

    [Fact]
    public async Task A_retry_within_the_grace_that_loses_the_move_to_a_concurrent_retry_gets_only_an_access_token()
    {
        var hook = new CommandHook();
        await using var host = await StartAsync(new HostSettings { Services = hook.Register });
        var session = await host.SignInAsync("two-retries@example.test");
        Assert.NotNull(CookieOf(await host.RefreshAsync(session.Cookie)));
        host.Time.Advance(TimeSpan.FromSeconds(5));
        HttpResponseMessage? winner = null;
        // A second retry of the same exchanged token replaces the successor after this retry read it, before this retry moves the token.
        hook.Arm(CommandHook.Updates("refresh_tokens", "ReplacedByTokenId"), async () => winner = await host.RefreshAsync(session.Cookie));

        var loser = await host.RefreshAsync(session.Cookie);

        Assert.Equal(1, hook.Fired);
        Assert.NotNull(winner);
        Assert.Equal(HttpStatusCode.OK, winner.StatusCode);
        // The loser's replacement was never handed out: it is deleted, and the winner's token is the only live one.
        await AssertOnlyTheWinnersTokenLivesAsync(host, winner, loser, tokenRows: 3);
    }

    /// <summary>The loser got a fresh access token but no cookie, the winner's cookie is the only live token and still renews, and the session stands.</summary>
    private static async Task AssertOnlyTheWinnersTokenLivesAsync(IdentityTestHost host, HttpResponseMessage? winner, HttpResponseMessage loser, int tokenRows)
    {
        Assert.NotNull(winner);
        var winnerCookie = CookieOf(winner)!.Value;
        var loserAccess = await ReadAsync<AccessTokenResponse>(loser);
        Assert.Null(CookieOf(loser));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Me, loserAccess.AccessToken)).StatusCode);
        Assert.Equal([SecureTokens.Hash(winnerCookie)], await LiveRefreshTokenHashesAsync(host));
        Assert.Equal(tokenRows, await host.WithDbAsync(db => db.Set<LyraRefreshToken>().CountAsync(TestContext.Current.CancellationToken)));
        Assert.Null(await host.SessionRevokedAtAsync());
        Assert.Equal(HttpStatusCode.OK, (await host.RefreshAsync(winnerCookie)).StatusCode);
    }

    private static Task<List<string>> LiveRefreshTokenHashesAsync(IdentityTestHost host) =>
        host.WithDbAsync(async db =>
        {
            var revoked = await db.Set<LyraSession>().Where(session => session.RevokedAt != null).Select(session => session.Id)
                .ToListAsync(TestContext.Current.CancellationToken);
            return await db.Set<LyraRefreshToken>().Where(token => token.UsedAt == null && !revoked.Contains(token.SessionId))
                .Select(token => token.TokenHash).ToListAsync(TestContext.Current.CancellationToken);
        });
}
