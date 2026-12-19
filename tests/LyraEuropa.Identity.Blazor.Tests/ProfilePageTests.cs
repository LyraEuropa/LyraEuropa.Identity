using Bunit;
using AngleSharp.Dom;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ProfilePageTests : BunitContext
{
    private static readonly UserProfile Ada = new(Guid.NewGuid(), "ada@example.test", "Ada", true, false, false, []);

    [Fact]
    public void The_page_says_it_is_loading_until_the_profile_arrives_then_fills_the_name()
    {
        var me = PageServer.Pending();
        PageServer.Use(this, (_, route) => route == IdentityRoutes.Me ? me.Task : null);

        var page = Render<Profile>();

        Assert.Equal("Loading.", page.Find("[role=status]").TextContent);
        Assert.Empty(page.FindAll("form"));

        me.SetResult(FakeIdentityServer.Json(Ada));

        page.WaitForAssertion(() => Assert.Equal("Ada", page.Find("#oe-identity-display-name").GetAttribute("value")));
        Assert.Contains("E-mail address: ada@example.test (confirmed)", page.Markup, StringComparison.Ordinal);
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public void An_unconfirmed_address_is_marked_as_such()
    {
        PageServer.Use(this, (_, route) => route == IdentityRoutes.Me ? PageServer.Answer(FakeIdentityServer.Json(Ada with { EmailConfirmed = false })) : null);

        var page = Render<Profile>();

        page.WaitForAssertion(() => Assert.Contains("E-mail address: ada@example.test (not confirmed)", page.Markup, StringComparison.Ordinal));
    }

    [Fact]
    public void A_profile_the_server_refuses_shows_the_reason_and_no_form()
    {
        PageServer.Use(this, (_, route) => route == IdentityRoutes.Me ? PageServer.Refused(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden) : null);

        var page = Render<Profile>();

        AssertAlert(page, "You do not have access to this action.");
        Assert.Empty(page.FindAll("form"));
        Assert.Empty(page.FindAll("[role=status]"));
    }

    [Fact]
    public void Saving_the_name_sends_it_disables_the_buttons_while_in_flight_and_says_it_is_saved()
    {
        var saved = PageServer.Pending();
        var server = PageServer.Use(this, (method, route) => route != IdentityRoutes.Me ? null
            : method == HttpMethod.Put ? saved.Task
            : PageServer.Answer(FakeIdentityServer.Json(Ada)));
        var page = OpenLoaded();

        page.Find("#oe-identity-display-name").Change("Ada Lovelace");
        page.Find("form").Submit();

        page.WaitForAssertion(() => Assert.All(ProfileButtons(page), BusyButton.AssertBusy));
        saved.SetResult(new HttpResponseMessage(HttpStatusCode.NoContent));

        page.WaitForAssertion(() => Assert.Equal("Your display name is saved.", page.Find("[role=status]").TextContent));
        Assert.All(ProfileButtons(page), BusyButton.AssertIdle);
        var sent = Assert.Single(server.Requests, request => request.Method == HttpMethod.Put);
        Assert.Contains("\"displayName\":\"Ada Lovelace\"", sent.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_refused_name_shows_the_reason_and_no_status()
    {
        PageServer.Use(this, (method, route) => route != IdentityRoutes.Me ? null
            : method == HttpMethod.Put ? PageServer.Refused(HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed)
            : PageServer.Answer(FakeIdentityServer.Json(Ada)));
        var page = OpenLoaded();

        page.Find("#oe-identity-display-name").Change(" ");
        page.Find("form").Submit();

        AssertAlert(page, "A field is missing or malformed.");
        Assert.Empty(page.FindAll("[role=status]"));
    }

    [Fact]
    public void Changing_the_password_sends_both_passwords_clears_the_fields_and_says_it_is_changed()
    {
        var server = PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.Me => PageServer.Answer(FakeIdentityServer.Json(Ada)),
            IdentityRoutes.ChangePassword => PageServer.NoContent(),
            _ => null,
        });
        var page = OpenLoaded();

        ChangePassword(page);

        page.WaitForAssertion(() => Assert.Equal("Your password is changed.", page.Find("[role=status]").TextContent));
        var sent = server.SentTo(IdentityRoutes.ChangePassword);
        Assert.Contains("\"currentPassword\":\"old horse\"", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"newPassword\":\"new horse battery\"", sent.Body, StringComparison.Ordinal);
        AssertEmptyField(page, "#oe-identity-current-password");
        AssertEmptyField(page, "#oe-identity-new-password");
    }

    [Fact]
    public void A_wrong_current_password_reads_as_a_wrong_password_and_replaces_an_earlier_status()
    {
        var calls = 0;
        PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.Me => PageServer.Answer(FakeIdentityServer.Json(Ada)),
            IdentityRoutes.ChangePassword => Interlocked.Increment(ref calls) == 1
                ? PageServer.NoContent()
                : PageServer.Refused(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials),
            _ => null,
        });
        var page = OpenLoaded();
        ChangePassword(page);
        page.WaitForAssertion(() => Assert.Equal("Your password is changed.", page.Find("[role=status]").TextContent));

        ChangePassword(page);

        AssertAlert(page, "Wrong password.");
        Assert.Empty(page.FindAll("[role=status]"));
    }

    [Fact]
    public void Turning_the_authenticator_off_reloads_the_profile_and_shows_it_off()
    {
        var twoFactorOn = true;
        var server = PageServer.Use(this, (_, route) => route switch
        {
            IdentityRoutes.Me => PageServer.Answer(FakeIdentityServer.Json(Ada with { TwoFactorEnabled = twoFactorOn })),
            IdentityRoutes.TwoFactorDisable => Disable(),
            _ => null,
        });
        var page = Render<Profile>();
        page.WaitForElement("#oe-identity-two-factor-password").Change("correct horse");

        page.FindAll("form")[2].Submit();

        page.WaitForAssertion(() => Assert.Contains("The authenticator is off.", page.Markup, StringComparison.Ordinal));
        Assert.Equal(2, server.Requests.Count(request => request.Method == HttpMethod.Get && request.Path.EndsWith("/me", StringComparison.Ordinal)));

        Task<HttpResponseMessage> Disable()
        {
            twoFactorOn = false;
            return PageServer.NoContent();
        }
    }

    private static void ChangePassword(IRenderedComponent<Profile> page)
    {
        page.Find("#oe-identity-current-password").Change("old horse");
        page.Find("#oe-identity-new-password").Change("new horse battery");
        page.FindAll("form")[1].Submit();
    }

    // The name and password buttons; the authenticator section has its own busy state.
    private static List<IElement> ProfileButtons(IRenderedComponent<Profile> page) =>
        page.FindAll("button[type=submit]").Take(2).ToList();

    private IRenderedComponent<Profile> OpenLoaded()
    {
        var page = Render<Profile>();
        page.WaitForElement("#oe-identity-display-name");
        return page;
    }
}
