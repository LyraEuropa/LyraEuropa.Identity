using Bunit;
using Microsoft.AspNetCore.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ConfirmEmailPageTests : BunitContext
{
    [Fact]
    public void Opening_the_link_asks_for_the_password_and_confirms_nothing_on_its_own()
    {
        var server = Serve(new HttpResponseMessage(HttpStatusCode.NoContent));
        Open("/account/confirm-email?token=link-token");

        var page = Render<ConfirmEmail>();

        Assert.NotNull(page.Find("#oe-identity-password"));
        Assert.Equal(0, server.CountFor("/email/confirm"));
        Assert.Empty(page.FindAll("[role=status]"));
    }

    [Fact]
    public void The_password_and_the_token_are_sent_together_and_a_success_says_the_address_is_confirmed()
    {
        var server = Serve(new HttpResponseMessage(HttpStatusCode.NoContent));
        Open("/account/confirm-email?token=link-token");
        var page = Render<ConfirmEmail>();

        page.Find("#oe-identity-password").Change("correct horse battery");
        page.Find("form").Submit();

        page.WaitForAssertion(() => Assert.Equal("Your e-mail address is confirmed.", page.Find("[role=status]").TextContent));
        var sent = Assert.Single(server.Requests, request => request.Path.EndsWith("/email/confirm", StringComparison.Ordinal));
        Assert.Contains("\"token\":\"link-token\"", sent.Body, StringComparison.Ordinal);
        Assert.Contains("\"password\":\"correct horse battery\"", sent.Body, StringComparison.Ordinal);
        Assert.Empty(page.FindAll("form"));
    }

    [Fact]
    public void A_wrong_password_keeps_the_form_and_points_to_the_password_reset()
    {
        Serve(FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials));
        Open("/account/confirm-email?token=link-token");
        var page = Render<ConfirmEmail>();

        page.Find("#oe-identity-password").Change("not the password");
        page.Find("form").Submit();

        page.WaitForAssertion(() => Assert.StartsWith("Wrong password.", page.Find("[role=alert]").TextContent, StringComparison.Ordinal));
        Assert.NotNull(page.Find($"a[href='{IdentityPagePaths.ForgotPassword}']"));
        Assert.NotNull(page.Find("form"));
        Assert.Empty(page.FindAll("[role=status]"));
    }

    [Fact]
    public void A_link_without_a_token_says_so_and_shows_no_form()
    {
        var server = Serve(new HttpResponseMessage(HttpStatusCode.NoContent));
        Open("/account/confirm-email");

        var page = Render<ConfirmEmail>();

        Assert.Equal(IdentityMessages.Describe(IdentityErrorCodes.InvalidToken), page.Find("[role=alert]").TextContent);
        Assert.Empty(page.FindAll("form"));
        Assert.Equal(0, server.CountFor("/email/confirm"));
    }

    private void Open(string address) => Services.GetRequiredService<NavigationManager>().NavigateTo(address);

    private FakeIdentityServer Serve(HttpResponseMessage confirmed)
    {
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/identity/email/confirm" => confirmed,
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        }));
        PageServer.Attach(this, server);
        return server;
    }
}
