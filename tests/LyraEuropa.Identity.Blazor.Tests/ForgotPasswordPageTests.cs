using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ForgotPasswordPageTests : BunitContext
{
    [Fact]
    public void Sending_the_address_is_busy_while_in_flight_then_says_a_link_may_follow_without_saying_whether_the_account_exists()
    {
        var sent = PageServer.Pending();
        var server = PageServer.Use(this, (_, route) => route == IdentityRoutes.ForgotPassword ? sent.Task : null);
        var page = Render<ForgotPassword>();
        Assert.Equal(IdentityPagePaths.Login, page.Find("a").GetAttribute("href"));

        page.Find("#oe-identity-email").Change("ada@example.test");
        page.Find("form").Submit();

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button")));
        sent.SetResult(new HttpResponseMessage(HttpStatusCode.Accepted));

        page.WaitForAssertion(() => Assert.Equal("If an account uses this address, a reset link has been sent to it.", page.Find("[role=status]").TextContent));
        Assert.Empty(page.FindAll("form"));
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Contains("\"email\":\"ada@example.test\"", server.SentTo(IdentityRoutes.ForgotPassword).Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_refused_request_shows_the_reason_and_keeps_the_form()
    {
        PageServer.Use(this, (_, route) => route == IdentityRoutes.ForgotPassword ? PageServer.Refused(HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests) : null);
        var page = Render<ForgotPassword>();

        page.Find("#oe-identity-email").Change("ada@example.test");
        page.Find("form").Submit();

        AssertAlert(page, "Too many requests. Wait a moment and try again.");
        Assert.NotNull(page.Find("form"));
        BusyButton.AssertIdle(page.Find("button"));
        Assert.Empty(page.FindAll("[role=status]"));
    }
}
