namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>The authenticator steps the two-factor tests share: turn it on, get the login challenge, compute the code of the moment.</summary>
public static class TwoFactorActions
{
    /// <summary>Signs a new user in and turns the authenticator on; returns the session, the setup and the recovery codes.</summary>
    public static async Task<(TestSession Session, TwoFactorSetupResponse Setup, IReadOnlyList<string> Codes)> EnableAsync(IdentityTestHost host, string email)
    {
        var session = await host.SignInAsync(email);
        var setup = await ReadAsync<TwoFactorSetupResponse>(await host.PostAsync(IdentityRoutes.TwoFactorSetup, null, session.AccessToken));
        var codes = await ReadAsync<RecoveryCodesResponse>(
            await host.PostAsync(IdentityRoutes.TwoFactorEnable, new TwoFactorEnableRequest(CodeNow(host, setup), Password), session.AccessToken));
        return (session, setup, codes.Codes);
    }

    /// <summary>Logs in with the password only and returns the second-step token the server hands back.</summary>
    public static async Task<string> ChallengeAsync(IdentityTestHost host, string email)
    {
        var challenge = await ReadAsync<LoginResult>(await host.LoginAsync(email));
        Assert.True(challenge.RequiresTwoFactor);
        return challenge.TwoFactorToken!;
    }

    public static string CodeNow(IdentityTestHost host, TwoFactorSetupResponse setup) =>
        TotpAlgorithm.Compute(Base32.Decode(setup.SharedKey), TotpAlgorithm.StepAt(host.Time.GetUtcNow()));
}
