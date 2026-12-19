using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class RegisterPageTests : BunitContext
{
    private static readonly IdentityFeatures Features = new(true, true, true, false, IdentityAuthorizationMode.None, true, 10);

    [Fact]
    public void An_accepted_registration_only_says_to_check_the_mailbox()
    {
        var server = Serve(new HttpResponseMessage(HttpStatusCode.Accepted));
        var page = Render<Register>();

        Fill(page);

        page.WaitForAssertion(() => Assert.Equal("Check your e-mail: open the link we sent to finish.", page.Find("[role=status]").TextContent));
        Assert.DoesNotContain("created", page.Markup, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Empty(page.FindAll("form"));
        Assert.Equal(1, server.CountFor("/register"));
    }

    [Fact]
    public void A_created_account_keeps_the_created_message()
    {
        var profile = new UserProfile(Guid.NewGuid(), "ada@example.test", "Ada", false, false, false, []);
        Serve(FakeIdentityServer.Json(profile, HttpStatusCode.Created), Features with { EmailConfirmationRequired = false });
        var page = Render<Register>();

        Fill(page);

        page.WaitForAssertion(() => Assert.Equal("Your account is created.", page.Find("[role=status]").TextContent));
    }

    private static void Fill(IRenderedComponent<Register> page)
    {
        page.WaitForElement("#oe-identity-name").Change("Ada");
        SubmitPassword(page, "correct horse battery");
    }

    private FakeIdentityServer Serve(HttpResponseMessage registered, IdentityFeatures? features = null)
    {
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/identity/features" => FakeIdentityServer.Json(features ?? Features),
            "/api/identity/register" => registered,
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        }));
        PageServer.Attach(this, server);
        return server;
    }
}
