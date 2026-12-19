using Bunit;
using Microsoft.AspNetCore.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class LoginPageTests : BunitContext
{
    private static readonly string Token = TestTokens.For("u1", "Ada", "ada@example.test");
    private static readonly IdentityFeatures Features = new(true, false, true, false, IdentityAuthorizationMode.None, true, 10);

    [Fact]
    public void Password_then_code_opens_the_session_and_goes_to_the_local_return_address()
    {
        var server = Serve(twoFactor: true);
        var navigation = Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo("/account/login?returnUrl=%2Fprojects%2F7");
        var page = Render<Login>();

        SubmitPassword(page, "correct horse");
        SubmitCode(page, "123456");

        page.WaitForAssertion(() => Assert.EndsWith("/projects/7", navigation.Uri, StringComparison.Ordinal));
        Assert.True(Services.GetRequiredService<IdentitySession>().HasAccessToken);
        var second = Assert.Single(server.Requests, request => request.Path.EndsWith("/login/two-factor", StringComparison.Ordinal));
        Assert.Contains("\"twoFactorToken\":\"step\"", second.Body, StringComparison.Ordinal);
        Assert.Contains("\"code\":\"123456\"", second.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_return_address_on_another_host_is_ignored()
    {
        Serve(twoFactor: false);
        var navigation = Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo("/account/login?returnUrl=%2F%2Fevil.example%2F");
        var page = Render<Login>();

        SubmitPassword(page, "correct horse");

        page.WaitForAssertion(() => Assert.Equal(navigation.BaseUri, navigation.Uri));
    }

    [Fact]
    public void A_refused_password_shows_the_message_and_clears_the_field()
    {
        Serve(twoFactor: false, refuse: true);
        var page = Render<Login>();

        SubmitPassword(page, "wrong");

        AssertAlert(page, "Wrong e-mail address or password.");
        AssertEmptyField(page, "#oe-identity-password");
        Assert.False(Services.GetRequiredService<IdentitySession>().HasAccessToken);
    }

    [Fact]
    public void Links_follow_the_server_features()
    {
        Serve(twoFactor: false, features: Features with { RegistrationOpen = false });
        var page = Render<Login>();

        page.WaitForAssertion(() => Assert.Single(page.FindAll("nav a")));
        Assert.Equal(IdentityPagePaths.ForgotPassword, page.Find("nav a").GetAttribute("href"));
    }

    [Theory]
    [InlineData(IdentityErrorCodes.InvalidToken, "The sign-in took too long or was already used. Sign in again.")]
    [InlineData(IdentityErrorCodes.LockedOut, "Too many failed attempts. Try again later.")]
    [InlineData(IdentityErrorCodes.AccountDisabled, "This account is disabled.")]
    public void A_second_step_that_can_no_longer_succeed_goes_back_to_the_password_step(string code, string message)
    {
        Serve(twoFactor: true, twoFactorError: code);
        var page = Render<Login>();

        SubmitPassword(page, "correct horse");
        SubmitCode(page, "123456");

        AssertAlert(page, message);
        Assert.Empty(page.FindAll("#oe-identity-code"));
        Assert.Equal("ada@example.test", page.Find("#oe-identity-email").GetAttribute("value"));
        AssertEmptyField(page, "#oe-identity-password");
        Assert.False(Services.GetRequiredService<IdentitySession>().HasAccessToken);
    }

    [Fact]
    public void A_wrong_code_stays_on_the_second_step_with_an_empty_code()
    {
        Serve(twoFactor: true, twoFactorError: IdentityErrorCodes.InvalidTwoFactorCode);
        var page = Render<Login>();

        SubmitPassword(page, "correct horse");
        SubmitCode(page, "000000");

        AssertStaysOnCodeStep(page);
    }

    [Fact]
    public void Another_account_can_be_chosen_from_the_second_step()
    {
        var server = Serve(twoFactor: true, twoFactorError: IdentityErrorCodes.InvalidTwoFactorCode);
        var page = Render<Login>();

        SubmitPassword(page, "correct horse");
        SubmitCode(page, "000000");
        page.WaitForElement("[role=alert]");
        page.Find("button.oe-identity-login-back").Click();

        page.WaitForElement("#oe-identity-email");
        AssertEmptyField(page, "#oe-identity-email");
        AssertEmptyField(page, "#oe-identity-password");
        Assert.Empty(page.FindAll("#oe-identity-code"));
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Equal(1, server.CountFor("/login/two-factor"));
    }

    private FakeIdentityServer Serve(bool twoFactor, bool refuse = false, IdentityFeatures? features = null, string? twoFactorError = null)
    {
        var server = new FakeIdentityServer((request, _) => Task.FromResult(Answer(request.RequestUri!.AbsolutePath)));
        PageServer.Attach(this, server);
        return server;

        HttpResponseMessage Answer(string path) => path switch
        {
            "/api/identity/features" => FakeIdentityServer.Json(features ?? Features),
            "/api/identity/login" when refuse => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials),
            "/api/identity/login" when twoFactor => FakeIdentityServer.Json(new LoginResult(null, null, true, "step")),
            "/api/identity/login/two-factor" when twoFactorError is not null => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, twoFactorError),
            "/api/identity/login" or "/api/identity/login/two-factor" =>
                FakeIdentityServer.Json(new LoginResult(Token, DateTimeOffset.UtcNow.AddMinutes(15), false, null)),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        };
    }
}
