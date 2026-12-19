using System.Text;
using Microsoft.AspNetCore.Components.Authorization;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentityClientStateEdgeTests
{
    [Fact]
    public async Task A_session_token_that_is_not_a_json_web_token_is_refused_when_the_state_is_read()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        using var scope = harness.Services.CreateScope();
        harness.SignIn("opaque-token");

        var error = await Assert.ThrowsAsync<FormatException>(() =>
            scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>().GetAuthenticationStateAsync());

        Assert.Contains("JSON web token", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Number_and_boolean_claims_keep_their_json_text_and_array_items_become_one_claim_each()
    {
        var token = $"{Encode("""{"alg":"HS256"}""")}.{Encode("""{"sub":"u1","exp":1767254400,"mfa":true,"role":["reader",7]}""")}.signature";

        var user = AccessTokenClaims.ToPrincipal(token);

        Assert.Equal("1767254400", user.FindFirst("exp")?.Value);
        Assert.Equal("true", user.FindFirst("mfa")?.Value);
        Assert.Equal(["reader", "7"], user.FindAll("role").Select(claim => claim.Value));
        Assert.True(user.IsInRole("reader"));
        Assert.Equal(AccessTokenClaims.AuthenticationType, user.Identity?.AuthenticationType);
    }

    [Fact]
    public void An_organization_selection_raises_changed_only_when_it_really_changes()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        var organization = harness.Services.GetRequiredService<CurrentOrganization>();
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var seen = new List<Guid?>();
        organization.Changed += () => seen.Add(organization.Id);

        organization.Select(null);
        organization.Select(first);
        organization.Select(first);
        organization.Select(second);
        organization.Select(null);
        organization.Select(null);

        Assert.Equal([first, second, null], seen);
    }

    [Fact]
    public void A_disposed_organization_selection_survives_a_sign_out()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.OK);
        var server = harness.Server;
        harness.SignIn(TestTokens.For("u1", "Ada", "ada@example.test"));
        var organization = new CurrentOrganization(harness.Session);
        var selected = Guid.NewGuid();
        organization.Select(selected);

        organization.Dispose();
        harness.Session.SignedOut();

        Assert.Equal(selected, organization.Id);
    }

    private static string Encode(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
