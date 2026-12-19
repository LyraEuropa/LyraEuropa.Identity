using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class LoginPageFeatureTests : BunitContext
{
    private static readonly IdentityFeatures Features = new(true, false, true, false, IdentityAuthorizationMode.None, true, 10);

    [Fact]
    public void Both_links_show_when_reset_and_registration_are_available()
    {
        Serve(Features);

        var page = Render<Login>();

        page.WaitForAssertion(() => Assert.Equal(
            [IdentityPagePaths.ForgotPassword, IdentityPagePaths.Register],
            page.FindAll("nav a").Select(link => link.GetAttribute("href"))));
    }

    [Fact]
    public void Without_password_reset_only_the_registration_link_shows()
    {
        Serve(Features with { PasswordResetAvailable = false });

        var page = Render<Login>();

        page.WaitForAssertion(() => Assert.Equal(IdentityPagePaths.Register, Assert.Single(page.FindAll("nav a")).GetAttribute("href")));
    }

    [Fact]
    public void Without_the_features_no_link_shows_and_the_form_stays_usable()
    {
        var server = Serve(null);

        var page = Render<Login>();

        page.WaitForAssertion(() => Assert.Equal(1, server.CountFor("/features")));
        Assert.Empty(page.FindAll("nav a"));
        Assert.NotNull(page.Find("#oe-identity-email"));
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public void A_refused_code_keeps_the_code_form_clears_it_and_shows_the_reason()
    {
        var server = PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.Features => PageServer.Answer(FakeIdentityServer.Json(Features)),
            IdentityRoutes.Login => PageServer.Answer(FakeIdentityServer.Json(new LoginResult(null, null, true, "step"))),
            IdentityRoutes.LoginTwoFactor => PageServer.Refused(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode),
            _ => null,
        });
        var page = Render<Login>();
        SubmitPassword(page, "correct horse");

        SubmitCode(page, "000000");

        AssertStaysOnCodeStep(page);
        Assert.Contains("\"code\":\"000000\"", server.SentTo(IdentityRoutes.LoginTwoFactor).Body, StringComparison.Ordinal);
    }

    [Fact]
    public void Each_step_announces_its_button_as_busy_while_its_call_is_in_flight()
    {
        var login = PageServer.Pending();
        var code = PageServer.Pending();
        PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.Features => PageServer.Answer(FakeIdentityServer.Json(Features)),
            IdentityRoutes.Login => login.Task,
            IdentityRoutes.LoginTwoFactor => code.Task,
            _ => null,
        });
        var page = Render<Login>();
        page.Find("#oe-identity-email").Change("ada@example.test");
        page.Find("#oe-identity-password").Change("correct horse");
        BusyButton.AssertIdle(page.Find("button"));

        page.Find("form").Submit();

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button")));
        login.SetResult(FakeIdentityServer.Json(new LoginResult(null, null, true, "step")));
        page.WaitForElement("#oe-identity-code").Change("000000");
        BusyButton.AssertIdle(page.Find("button"));

        page.Find("form").Submit();

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button")));
        code.SetResult(FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidTwoFactorCode));
        AssertAlert(page, "Wrong or expired code.");
        BusyButton.AssertIdle(page.Find("button"));
    }

    // Null features: the features route is not served (404), as when the call fails.
    private FakeIdentityServer Serve(IdentityFeatures? features) =>
        PageServer.Use(this, (_, route) => route == IdentityRoutes.Features && features is not null ? PageServer.Answer(FakeIdentityServer.Json(features)) : null);
}
