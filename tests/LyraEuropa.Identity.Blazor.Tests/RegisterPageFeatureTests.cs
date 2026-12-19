using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class RegisterPageFeatureTests : BunitContext
{
    private static readonly IdentityFeatures Features = new(true, true, true, false, IdentityAuthorizationMode.None, true, 10);
    private static readonly UserProfile Created = new(Guid.NewGuid(), "ada@example.test", "Ada", false, false, false, []);

    [Fact]
    public void Closed_registration_shows_no_form_and_says_so()
    {
        Serve(Features with { RegistrationOpen = false }, null);

        var page = Render<Register>();

        page.WaitForAssertion(() => Assert.Contains("Account creation is closed on this application.", page.Markup, StringComparison.Ordinal));
        Assert.Empty(page.FindAll("form"));
    }

    [Fact]
    public void The_server_minimum_length_is_announced_and_set_on_the_field()
    {
        Serve(Features, null);

        var page = Render<Register>();

        page.WaitForAssertion(() => Assert.Equal("At least 10 characters.", page.Find("small").TextContent));
        Assert.Equal("10", page.Find("#oe-identity-password").GetAttribute("minlength"));
        Assert.Equal(IdentityPagePaths.Login, page.Find("form + p a").GetAttribute("href"));
    }

    [Fact]
    public void Without_the_features_the_form_still_works_with_no_length_hint_and_a_plain_created_message()
    {
        var server = Serve(null, PageServer.Answer(FakeIdentityServer.Json(Created, HttpStatusCode.Created)));
        var page = Render<Register>();
        page.WaitForAssertion(() => Assert.Equal(1, server.CountFor("/features")));
        Assert.Empty(page.FindAll("small"));
        Assert.Equal("0", page.Find("#oe-identity-password").GetAttribute("minlength"));

        Fill(page);

        page.WaitForAssertion(() => Assert.Equal("Your account is created.", page.Find("[role=status]").TextContent));
        Assert.Equal(IdentityPagePaths.Login, page.Find("[role=status] + p a").GetAttribute("href"));
        var sent = server.SentTo(IdentityRoutes.Register);
        Assert.Contains("\"email\":\"ada@example.test\"", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"password\":\"correct horse battery\"", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"displayName\":\"Ada\"", sent.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_created_account_that_needs_its_address_confirmed_says_to_open_the_link()
    {
        Serve(Features, PageServer.Answer(FakeIdentityServer.Json(Created, HttpStatusCode.Created)));
        var page = Render<Register>();

        Fill(page);

        page.WaitForAssertion(() => Assert.Equal(
            "Your account is created. Open the link sent to your e-mail address to confirm it, then sign in.",
            page.Find("[role=status]").TextContent));
    }

    [Fact]
    public void A_refused_registration_shows_the_reason_keeps_the_form_and_clears_the_password()
    {
        var registered = PageServer.Pending();
        Serve(Features, registered.Task);
        var page = Render<Register>();

        Fill(page);

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button")));
        registered.SetResult(FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword));

        AssertAlert(page, "This password is too weak.");
        Assert.NotNull(page.Find("form"));
        BusyButton.AssertIdle(page.Find("button"));
        AssertEmptyField(page, "#oe-identity-password");
        Assert.Equal("ada@example.test", page.Find("#oe-identity-email").GetAttribute("value"));
        Assert.Empty(page.FindAll("[role=status]"));
    }

    private static void Fill(IRenderedComponent<Register> page)
    {
        page.WaitForElement("#oe-identity-name").Change("Ada");
        SubmitPassword(page, "correct horse battery");
    }

    // Null features: the features route is not served (404), as when the call fails.
    private FakeIdentityServer Serve(IdentityFeatures? features, Task<HttpResponseMessage>? registered) =>
        PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.Features when features is not null => PageServer.Answer(FakeIdentityServer.Json(features)),
            IdentityRoutes.Register => registered,
            _ => null,
        });
}
