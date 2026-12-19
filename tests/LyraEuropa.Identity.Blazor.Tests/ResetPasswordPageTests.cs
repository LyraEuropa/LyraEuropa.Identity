using Bunit;
using Microsoft.AspNetCore.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ResetPasswordPageTests : BunitContext
{
    [Fact]
    public void A_link_without_a_token_says_so_and_shows_no_form()
    {
        var server = PageServer.Use(this, (_, route) => route == IdentityRoutes.ResetPassword ? PageServer.NoContent() : null);
        Open("/account/reset-password");

        var page = Render<ResetPassword>();

        Assert.Equal(IdentityMessages.Describe(IdentityErrorCodes.InvalidToken), page.Find("[role=alert]").TextContent);
        Assert.Empty(page.FindAll("form"));
        Assert.Empty(server.Requests);
    }

    [Fact]
    public void The_token_and_the_new_password_are_sent_together_and_a_success_points_to_the_sign_in()
    {
        var reset = PageServer.Pending();
        var server = PageServer.Use(this, (_, route) => route == IdentityRoutes.ResetPassword ? reset.Task : null);
        Open("/account/reset-password?token=link-token");
        var page = Render<ResetPassword>();

        page.Find("#oe-identity-password").Change("new horse battery");
        BusyButton.AssertIdle(page.Find("button"));
        page.Find("form").Submit();

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button")));
        reset.SetResult(new HttpResponseMessage(HttpStatusCode.NoContent));

        page.WaitForAssertion(() => Assert.Equal("Your password is changed. Every open session was closed.", page.Find("[role=status]").TextContent));
        Assert.Equal(IdentityPagePaths.Login, page.Find("a").GetAttribute("href"));
        Assert.Empty(page.FindAll("form"));
        Assert.Empty(page.FindAll("[role=alert]"));
        var sent = server.SentTo(IdentityRoutes.ResetPassword);
        Assert.Contains("\"token\":\"link-token\"", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"newPassword\":\"new horse battery\"", sent.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void A_refused_password_shows_the_reason_keeps_the_form_and_clears_the_field()
    {
        PageServer.Use(this, (_, route) => route == IdentityRoutes.ResetPassword ? PageServer.Refused(HttpStatusCode.BadRequest, IdentityErrorCodes.WeakPassword) : null);
        Open("/account/reset-password?token=link-token");
        var page = Render<ResetPassword>();

        page.Find("#oe-identity-password").Change("short");
        page.Find("form").Submit();

        AssertAlert(page, "This password is too weak.");
        Assert.NotNull(page.Find("form"));
        AssertEmptyField(page, "#oe-identity-password");
        Assert.Empty(page.FindAll("[role=status]"));
    }

    private void Open(string address) => Services.GetRequiredService<NavigationManager>().NavigateTo(address);
}
