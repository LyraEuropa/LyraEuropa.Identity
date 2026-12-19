using Microsoft.AspNetCore.Authorization;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentityClientStateTests
{
    [Fact]
    public void Signing_out_clears_the_selected_organization_so_the_next_user_does_not_inherit_it()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.NoContent);
        var server = harness.Server;
        var organization = harness.Services.GetRequiredService<CurrentOrganization>();
        harness.SignIn(TestTokens.For("u1", "Ada", "ada@example.test"));
        organization.Select(Guid.NewGuid());

        harness.Session.SignedOut();

        Assert.Null(organization.Id);
    }

    [Fact]
    public void A_renewal_keeps_the_selected_organization()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.NoContent);
        var server = harness.Server;
        var organization = harness.Services.GetRequiredService<CurrentOrganization>();
        var selected = Guid.NewGuid();
        harness.SignIn(TestTokens.For("u1", "Ada", "ada@example.test"));
        organization.Select(selected);

        harness.Session.SignedIn(TestTokens.For("u1", "Ada", "ada@example.test"), harness.Clock.GetUtcNow().AddMinutes(30));

        Assert.Equal(selected, organization.Id);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task The_administrator_policy_follows_the_administrator_claim(bool administrator, bool allowed)
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.NoContent);
        var server = harness.Server;
        var user = AccessTokenClaims.ToPrincipal(TestTokens.For("u1", "Ada", "ada@example.test", administrator));

        var result = await harness.Services.GetRequiredService<IAuthorizationService>().AuthorizeAsync(user, IdentityClientPolicies.Administrator);

        Assert.Equal(allowed, result.Succeeded);
    }
}
