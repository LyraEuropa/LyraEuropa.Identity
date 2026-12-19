namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>The people and organizations many tests start from, and the calls they repeat, so a test only spells out what is particular to it.</summary>
public static class TestScenarios
{
    /// <summary>An administrator and a plain user named bob, both signed in.</summary>
    public static async Task<(TestSession Admin, TestSession Bob)> SignInAdministratorAndBobAsync(this IdentityTestHost host)
    {
        var admin = await host.SignInAdministratorAsync();
        var bob = await host.SignInAsync("bob@example.test");
        return (admin, bob);
    }

    /// <summary>An owner and a plain user named bob, both signed in, and the organization "Team" the owner created.</summary>
    public static async Task<(TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpTeamWithoutAdministratorAsync(this IdentityTestHost host)
    {
        var owner = await host.SignInAsync("owner@example.test");
        var bob = await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        return (owner, bob, organization);
    }

    /// <summary>An administrator, then the team of <see cref="SetUpTeamWithoutAdministratorAsync"/>.</summary>
    public static async Task<(TestSession Admin, TestSession Owner, TestSession Bob, OrganizationSummary Organization)> SetUpTeamAsync(this IdentityTestHost host)
    {
        var admin = await host.SignInAdministratorAsync();
        var (owner, bob, organization) = await host.SetUpTeamWithoutAdministratorAsync();
        return (admin, owner, bob, organization);
    }

    /// <summary>Registers, confirms through the e-mailed link and signs in.</summary>
    public static async Task<TestSession> ConfirmedSignInAsync(this IdentityTestHost host, string email)
    {
        await host.RegisterAsync(email);
        var confirmed = await host.PostAsync(IdentityRoutes.ConfirmEmail, new ConfirmEmailRequest(host.Email!.Last("confirm", email).Token, Password));
        Assert.Equal(HttpStatusCode.NoContent, confirmed.StatusCode);
        return await host.SignInAsync(email, register: false);
    }

    /// <summary>Exchanges a refresh cookie, with the anti-forgery guard header the browser client sends.</summary>
    public static Task<HttpResponseMessage> RefreshAsync(this IdentityTestHost host, string? cookie) =>
        host.SendAsync(HttpMethod.Post, IdentityRoutes.Refresh, cookie: cookie, guard: true);

    /// <summary>When the only session of the database was revoked, or null while it is live.</summary>
    public static Task<DateTime?> SessionRevokedAtAsync(this IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraSession>().Select(session => session.RevokedAt).SingleAsync(TestContext.Current.CancellationToken));

    /// <summary>Asserts a 202 with no body and no e-mail sent since <paramref name="sentBefore"/>: the answer for an address that gets nothing.</summary>
    public static async Task AssertAcceptedSilentlyAsync(this IdentityTestHost host, HttpResponseMessage response, int sentBefore)
    {
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(sentBefore, host.Email!.Sent.Count);
    }
}
