using Bunit;
using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using LyraEuropa.Identity.Blazor.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class RedirectToLoginEdgeTests : BunitContext
{
    [Fact]
    public void A_user_without_any_identity_is_sent_to_the_sign_in_page()
    {
        Services.AddOptions<LyraIdentityClientOptions>().Configure(options => options.ApiBaseAddress = ClientHarness.Api);
        // The bUnit authorization services, then a closer cascade that overrides its state with a principal without any identity.
        AddAuthorization();
        var navigation = Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo("/projects/7");
        var anonymous = Task.FromResult(new AuthenticationState(new ClaimsPrincipal()));

        var page = Render<RedirectToLogin>(parameters => parameters.AddCascadingValue(anonymous));

        Assert.Equal(navigation.BaseUri + "account/login?returnUrl=%2Fprojects%2F7", navigation.Uri);
        Assert.Equal("Redirecting to the sign-in page.", page.Find("p").TextContent);
    }

    [Fact]
    public void Without_an_authentication_state_it_fails_at_initialization_with_its_own_message_and_does_not_navigate()
    {
        Services.AddOptions<LyraIdentityClientOptions>().Configure(options => options.ApiBaseAddress = ClientHarness.Api);
        Services.AddAuthorizationCore();
        var navigation = Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo("/projects/7");

        var error = Assert.Throws<InvalidOperationException>(() => Render<RedirectToLogin>());

        Assert.StartsWith("RedirectToLogin needs a cascading Task<AuthenticationState>", error.Message, StringComparison.Ordinal);
        Assert.Equal(navigation.BaseUri + "projects/7", navigation.Uri);
    }
}
