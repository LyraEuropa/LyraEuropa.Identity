using Bunit;
using LyraEuropa.Identity.Blazor.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class TwoFactorSettingsTests : BunitContext
{
    private static readonly TwoFactorSetupResponse Setup = new("JBSWY3DPEHPK3PXP", "otpauth://totp/Example:ada@example.test?secret=JBSWY3DPEHPK3PXP");

    private int _changed;

    [Fact]
    public void Off_offers_the_set_up_and_the_set_up_shows_the_key_and_the_link_while_busy_in_between()
    {
        var setup = PageServer.Pending();
        var server = PageServer.Use(this, (_, route) => route == IdentityRoutes.TwoFactorSetup ? setup.Task : null);
        var settings = RenderSettings(enabled: false);
        Assert.Contains("The authenticator is off.", settings.Markup, StringComparison.Ordinal);

        BusyButton.AssertIdle(settings.Find("button"));
        settings.Find("button").Click();

        settings.WaitForAssertion(() => BusyButton.AssertBusy(settings.Find("button")));
        setup.SetResult(FakeIdentityServer.Json(Setup));

        settings.WaitForAssertion(() => Assert.Equal(Setup.SharedKey, settings.FindAll("dd code")[0].TextContent));
        Assert.Equal(Setup.AuthenticatorUri, settings.FindAll("dd code")[1].TextContent);
        Assert.NotNull(settings.Find("#oe-identity-two-factor-code"));
        Assert.Equal(HttpMethod.Post, server.SentTo(IdentityRoutes.TwoFactorSetup).Method);
        Assert.Empty(settings.FindAll("[role=alert]"));
    }

    [Fact]
    public void A_refused_set_up_shows_the_reason_and_keeps_the_set_up_button()
    {
        PageServer.Use(this, (_, route) => route == IdentityRoutes.TwoFactorSetup ? PageServer.Refused(HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled) : null);
        var settings = RenderSettings(enabled: false);

        settings.Find("button").Click();

        AssertAlert(settings, "This feature is turned off.");
        Assert.Equal("Set up an authenticator", settings.Find("button").TextContent);
        Assert.Empty(settings.FindAll("dd"));
    }

    [Fact]
    public void Turning_it_on_sends_the_code_and_the_password_then_shows_the_recovery_codes_once_and_notifies()
    {
        var server = PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.TwoFactorSetup => PageServer.Answer(FakeIdentityServer.Json(Setup)),
            IdentityRoutes.TwoFactorEnable => PageServer.Answer(FakeIdentityServer.Json(new RecoveryCodesResponse(["aaaa-1111", "bbbb-2222"]))),
            _ => null,
        });
        var settings = OpenSetup();

        Enable(settings, "123456");

        settings.WaitForAssertion(() => Assert.Equal(["aaaa-1111", "bbbb-2222"], settings.FindAll(".oe-identity-recovery-codes code").Select(code => code.TextContent)));
        Assert.StartsWith("The authenticator is on. Keep these recovery codes", settings.Find("[role=status]").TextContent, StringComparison.Ordinal);
        Assert.Empty(settings.FindAll("form"));
        Assert.Empty(settings.FindAll("dd"));
        Assert.Equal(1, _changed);
        var sent = server.SentTo(IdentityRoutes.TwoFactorEnable);
        Assert.Contains("\"code\":\"123456\"", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"currentPassword\":\"correct horse\"", sent.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void The_recovery_codes_stay_shown_when_the_parent_then_reports_the_authenticator_on()
    {
        PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.TwoFactorSetup => PageServer.Answer(FakeIdentityServer.Json(Setup)),
            IdentityRoutes.TwoFactorEnable => PageServer.Answer(FakeIdentityServer.Json(new RecoveryCodesResponse(["aaaa-1111"]))),
            _ => null,
        });
        var settings = OpenSetup();
        Enable(settings, "123456");
        settings.WaitForElement(".oe-identity-recovery-codes");

        settings.Render(parameters => parameters.Add(component => component.Enabled, true));

        Assert.Single(settings.FindAll(".oe-identity-recovery-codes code"));
        Assert.Empty(settings.FindAll("#oe-identity-two-factor-password"));
    }

    [Fact]
    public void A_wrong_code_shows_the_reason_keeps_the_key_clears_the_fields_and_notifies_nobody()
    {
        ServeRefusedEnable(IdentityErrorCodes.InvalidTwoFactorCode);
        var settings = OpenSetup();

        Enable(settings, "000000");

        AssertAlert(settings, "Wrong or expired code.");
        Assert.Equal(Setup.SharedKey, settings.FindAll("dd code")[0].TextContent);
        AssertEmptyField(settings, "#oe-identity-two-factor-code");
        AssertEmptyField(settings, "#oe-identity-two-factor-current-password");
        BusyButton.AssertIdle(settings.Find("button[type=submit]"));
        Assert.Empty(settings.FindAll(".oe-identity-recovery-codes"));
        Assert.Equal(0, _changed);
    }

    [Fact]
    public void A_wrong_current_password_when_turning_it_on_reads_as_a_wrong_password()
    {
        ServeRefusedEnable(IdentityErrorCodes.InvalidCredentials);
        var settings = OpenSetup();

        Enable(settings, "123456");

        AssertAlert(settings, "Wrong password.");
    }

    [Fact]
    public void On_asks_for_the_password_to_turn_it_off_sends_it_and_notifies()
    {
        var disabled = PageServer.Pending();
        var server = PageServer.Use(this, (_, route) => route == IdentityRoutes.TwoFactorDisable ? disabled.Task : null);
        var settings = RenderSettings(enabled: true);
        Assert.Contains("The authenticator is on: sign-in asks for its code.", settings.Markup, StringComparison.Ordinal);

        settings.Find("#oe-identity-two-factor-password").Change("correct horse");
        settings.Find("form").Submit();

        settings.WaitForAssertion(() => BusyButton.AssertBusy(settings.Find("button[type=submit]")));
        disabled.SetResult(new HttpResponseMessage(HttpStatusCode.NoContent));

        // The parent hears of the change inside the handler, before the settings render again: wait for that render too.
        settings.WaitForAssertion(() =>
        {
            Assert.Equal(1, _changed);
            AssertEmptyField(settings, "#oe-identity-two-factor-password");
            BusyButton.AssertIdle(settings.Find("button[type=submit]"));
        });
        Assert.Contains("\"password\":\"correct horse\"", server.SentTo(IdentityRoutes.TwoFactorDisable).Body, StringComparison.Ordinal);
        Assert.Empty(settings.FindAll("[role=alert]"));
    }

    [Fact]
    public void A_wrong_password_when_turning_it_off_keeps_it_on_and_notifies_nobody()
    {
        PageServer.Use(this, (_, route) => route == IdentityRoutes.TwoFactorDisable ? PageServer.Refused(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials) : null);
        var settings = RenderSettings(enabled: true);

        settings.Find("#oe-identity-two-factor-password").Change("wrong");
        settings.Find("form").Submit();

        AssertAlert(settings, "Wrong password.");
        Assert.NotNull(settings.Find("#oe-identity-two-factor-password"));
        Assert.Equal(0, _changed);
    }

    private static void Enable(IRenderedComponent<TwoFactorSettings> settings, string code)
    {
        settings.Find("#oe-identity-two-factor-current-password").Change("correct horse");
        settings.Find("#oe-identity-two-factor-code").Change(code);
        settings.Find("form").Submit();
    }

    private void ServeRefusedEnable(string errorCode) =>
        PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.TwoFactorSetup => PageServer.Answer(FakeIdentityServer.Json(Setup)),
            IdentityRoutes.TwoFactorEnable => PageServer.Refused(HttpStatusCode.BadRequest, errorCode),
            _ => null,
        });

    private IRenderedComponent<TwoFactorSettings> OpenSetup()
    {
        var settings = RenderSettings(enabled: false);
        settings.Find("button").Click();
        settings.WaitForElement("#oe-identity-two-factor-code");
        return settings;
    }

    private IRenderedComponent<TwoFactorSettings> RenderSettings(bool enabled) =>
        Render<TwoFactorSettings>(parameters => parameters
            .Add(component => component.Enabled, enabled)
            .Add(component => component.Changed, () => _changed++));
}
