using Bunit;
using Microsoft.AspNetCore.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ConfirmEmailPageErrorTests : BunitContext
{
    [Fact]
    public void A_refused_token_shows_its_reason_without_the_password_reset_hint_and_keeps_the_form()
    {
        var confirmed = PageServer.Pending();
        PageServer.Use(this, (_, route) => route == IdentityRoutes.ConfirmEmail ? confirmed.Task : null);
        Services.GetRequiredService<NavigationManager>().NavigateTo("/account/confirm-email?token=used-token");
        var page = Render<ConfirmEmail>();

        page.Find("#oe-identity-password").Change("correct horse battery");
        page.Find("form").Submit();

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button")));
        confirmed.SetResult(FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidToken));

        AssertAlert(page, "This link is wrong, already used or expired.");
        Assert.Empty(page.FindAll($"a[href='{IdentityPagePaths.ForgotPassword}']"));
        Assert.NotNull(page.Find("form"));
        AssertEmptyField(page, "#oe-identity-password");
        BusyButton.AssertIdle(page.Find("button"));
    }
}
