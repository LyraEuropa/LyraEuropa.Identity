using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Web;
using LyraEuropa.Identity.Blazor.Components;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ImpersonationComponentTests : BunitContext
{
    private static readonly Guid BobId = Guid.NewGuid();
    private static readonly Guid Team = Guid.NewGuid();
    private static readonly DateTimeOffset Later = DateTimeOffset.UtcNow.AddMinutes(15);

    [Fact]
    public void The_banner_stays_empty_for_a_user_acting_as_itself()
    {
        Serve(TestTokens.For("admin", "Admin", "admin@example.test", administrator: true));

        var banner = Render<ImpersonationBanner>();

        banner.WaitForAssertion(() => Assert.Empty(banner.FindAll("aside")));
        Assert.Empty(banner.Markup.Trim());
    }

    [Fact]
    public void The_banner_names_the_target_and_the_real_user_and_stops_back_to_the_actor()
    {
        var server = Serve(TestTokens.Impersonating("bob", "Bob", "bob@example.test", TestTokens.AdminActor),
            stop: () => FakeIdentityServer.Json(new AccessTokenResponse(TestTokens.For("admin", "Admin", "admin@example.test", administrator: true), Later)));
        var navigation = Services.GetRequiredService<NavigationManager>();

        var banner = Render<ImpersonationBanner>(parameters => parameters.Add(component => component.StoppedPath, "/admin/users"));
        banner.WaitForElement("aside");

        Assert.Equal(
            "You are viewing the application as Bob (bob@example.test). You are signed in as Admin (admin@example.test).",
            Normalize(banner.Find("[role=status]").TextContent));
        Assert.Equal("oe-identity-impersonation-status", banner.Find("aside").GetAttribute("aria-labelledby"));
        banner.Find("button").Click();

        banner.WaitForAssertion(() => Assert.Empty(banner.FindAll("aside")));
        Assert.EndsWith("/admin/users", navigation.Uri, StringComparison.Ordinal);
        Assert.Single(server.Requests, request => request.Path.EndsWith("/" + IdentityRoutes.ImpersonationStop, StringComparison.Ordinal));
    }

    [Fact]
    public void A_refused_stop_keeps_the_banner_and_says_why_and_an_unreadable_actor_is_not_named()
    {
        Serve(TestTokens.Impersonating("bob", "Bob", "bob@example.test", "\"opaque\""),
            stop: () => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        var navigation = Services.GetRequiredService<NavigationManager>();
        var before = navigation.Uri;

        var banner = Render<ImpersonationBanner>();
        banner.WaitForElement("aside");
        Assert.Empty(banner.FindAll("[role=status] span"));
        banner.Find("button").Click();

        AssertAlert(banner, "A field is missing or malformed.");
        Assert.Equal(before, navigation.Uri);
        Assert.Equal("false", banner.Find("button").GetAttribute("aria-busy"));
    }

    [Fact]
    public void A_target_without_name_or_address_is_still_announced()
    {
        Serve(TestTokens.For("admin", "Admin", "admin@example.test", administrator: true));
        var bare = Task.FromResult(new AuthenticationState(new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [new System.Security.Claims.Claim(IdentityClaimTypes.Actor, TestTokens.AdminActor)], "test"))));

        var banner = Render<ImpersonationBanner>(parameters => parameters.AddCascadingValue(bare));

        Assert.Equal(
            "You are viewing the application as another user. You are signed in as Admin (admin@example.test).",
            Normalize(banner.Find("[role=status]").TextContent));
    }

    [Fact]
    public void The_banner_refuses_to_run_without_an_authentication_state()
    {
        Services.AddOptions<LyraIdentityClientOptions>().Configure(options => options.ApiBaseAddress = ClientHarness.Api);
        Services.AddSingleton(TimeProvider.System);
        Services.AddSingleton<IdentitySession>();
        Services.AddSingleton<CurrentOrganization>();
        Services.AddHttpClient();
        Services.AddScoped<IdentityImpersonationClient>();

        var failure = Assert.Throws<InvalidOperationException>(() => Render<ImpersonationBanner>());

        Assert.StartsWith("ImpersonationBanner needs a cascading Task<AuthenticationState>", failure.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_form_sends_the_target_the_organization_and_the_trimmed_reason_then_opens_the_start_page()
    {
        var server = Serve(TestTokens.For("owner", "Owner", "owner@example.test"),
            start: () => FakeIdentityServer.Json(new ImpersonationResponse(Guid.NewGuid(), TestTokens.Impersonating("bob", "Bob", "bob@example.test", TestTokens.AdminActor), Later, Later)));
        var navigation = Services.GetRequiredService<NavigationManager>();

        var form = RenderForm(parameters => parameters.Add(component => component.OrganizationId, Team).Add(component => component.StartedPath, "/notes"));
        Assert.True(form.Find("button[type=submit]").HasAttribute("disabled"));
        form.Find("#oe-identity-view-as-reason").Change("  Ticket 7  ");
        form.Find("form").Submit();

        form.WaitForAssertion(() => Assert.EndsWith("/notes", navigation.Uri, StringComparison.Ordinal));
        var sent = AdminPageServer.Body<StartImpersonationRequest>(Assert.Single(server.Requests, request => request.Path.EndsWith("/" + IdentityRoutes.Impersonation, StringComparison.Ordinal)));
        Assert.Equal(new StartImpersonationRequest(BobId, Team, "Ticket 7"), sent);
        Assert.Equal("View the application as Bob", form.Find("h2").TextContent);
        Assert.Equal(Team, Services.GetRequiredService<CurrentOrganization>().Id);
    }

    [Fact]
    public async Task A_refused_start_says_why_and_cancel_calls_back()
    {
        Serve(TestTokens.For("owner", "Owner", "owner@example.test"), start: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var navigation = Services.GetRequiredService<NavigationManager>();
        var before = navigation.Uri;
        var cancelled = false;

        var form = RenderForm(parameters => parameters.Add(component => component.OnCancel, () => cancelled = true));
        form.Find("#oe-identity-view-as-reason").Change("Ticket 7");
        form.Find("form").Submit();

        AssertAlert(form, "You do not have access to this action.");
        Assert.Equal(before, navigation.Uri);
        await Button(form.Find("form"), "Cancel").ClickAsync(new MouseEventArgs());
        Assert.True(cancelled);
    }

    private IRenderedComponent<ViewAsForm> RenderForm(Action<ComponentParameterCollectionBuilder<ViewAsForm>> more) =>
        Render<ViewAsForm>(parameters =>
        {
            parameters.Add(component => component.TargetId, BobId).Add(component => component.TargetName, "Bob").Add(component => component.TargetEmail, "bob@example.test");
            more(parameters);
        });

    private static string Normalize(string text) => string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private FakeIdentityServer Serve(string token, Func<HttpResponseMessage>? stop = null, Func<HttpResponseMessage>? start = null)
    {
        var server = new FakeIdentityServer((request, _) => Task.FromResult(request.RequestUri!.AbsolutePath switch
        {
            "/api/identity/session/refresh" => FakeIdentityServer.Json(new AccessTokenResponse(token, Later)),
            "/api/identity/impersonation/stop" => stop!(),
            "/api/identity/impersonation" => start!(),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        }));
        PageServer.Attach(this, server);
        // bUnit registers a placeholder first, which the client's TryAdd keeps: the banner follows the real session.
        Services.AddScoped<AuthenticationStateProvider, IdentityAuthenticationStateProvider>();
        return server;
    }
}
