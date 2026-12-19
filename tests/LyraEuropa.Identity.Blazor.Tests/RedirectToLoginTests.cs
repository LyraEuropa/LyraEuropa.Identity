using Bunit;
using Microsoft.AspNetCore.Components;
using LyraEuropa.Identity.Blazor.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class RedirectToLoginTests : BunitContext
{
    [Fact]
    public void An_anonymous_user_is_sent_to_the_sign_in_page_with_the_current_address()
    {
        Services.AddOptions<LyraIdentityClientOptions>().Configure(options => options.ApiBaseAddress = ClientHarness.Api);
        AddAuthorization().SetNotAuthorized();
        var navigation = Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo("/projects/7?tab=files");

        Render<RedirectToLogin>();

        Assert.Equal(navigation.BaseUri + "account/login?returnUrl=%2Fprojects%2F7%3Ftab%3Dfiles", navigation.Uri);
    }

    [Fact]
    public void A_signed_in_user_without_the_right_stays_and_reads_why()
    {
        Services.AddOptions<LyraIdentityClientOptions>().Configure(options => options.ApiBaseAddress = ClientHarness.Api);
        AddAuthorization().SetAuthorized("Ada");
        var navigation = Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo("/admin/users");

        var page = Render<RedirectToLogin>();

        Assert.Equal("You do not have access to this page.", page.Find("[role=alert]").TextContent);
        Assert.Equal(navigation.BaseUri + "admin/users", navigation.Uri);
    }

    [Fact]
    public void The_sign_in_path_comes_from_the_options()
    {
        Services.AddOptions<LyraIdentityClientOptions>().Configure(options =>
        {
            options.ApiBaseAddress = ClientHarness.Api;
            options.LoginPath = "/connexion";
        });
        AddAuthorization().SetNotAuthorized();
        var navigation = Services.GetRequiredService<NavigationManager>();

        Render<RedirectToLogin>();

        Assert.Equal(navigation.BaseUri + "connexion?returnUrl=%2F", navigation.Uri);
    }
}
