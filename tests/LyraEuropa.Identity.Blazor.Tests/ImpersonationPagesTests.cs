using Bunit;
using Microsoft.AspNetCore.Components.Web;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class ImpersonationPagesTests : BunitContext
{
    private static readonly UserSummary Admin =
        new(Guid.NewGuid(), "admin@example.test", "Admin", EmailConfirmed: true, IsDisabled: false, IsAdministrator: true, TwoFactorEnabled: false, Created, null);
    private static readonly UserSummary Gone =
        new(Guid.NewGuid(), "gone@example.test", "Gone", EmailConfirmed: true, IsDisabled: true, IsAdministrator: false, TwoFactorEnabled: false, Created, null);
    private static readonly OrganizationMembership Acme = new(Guid.NewGuid(), "Acme", "acme", ["owner"]) { Manages = true };
    private static readonly OrganizationMembership Globex = new(Guid.NewGuid(), "Globex", "globex", []);
    private static readonly OrganizationMemberSummary Carol = new(Guid.NewGuid(), "carol@example.test", "Carol", []);
    private static readonly OrganizationMemberSummary Dan = new(Guid.NewGuid(), "dan@example.test", "Dan", []);
    private static readonly DateTimeOffset Started = new(2026, 3, 2, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Users_offers_view_as_only_on_enabled_accounts_that_are_not_administrators()
    {
        Serve(impersonation: true);
        var page = Render<AdminUsers>();
        page.WaitForAssertion(() => Assert.Single(page.FindAll("tbody tr button"), button => button.TextContent == "View as"));

        Assert.DoesNotContain(Row(page, "Admin").QuerySelectorAll("button"), button => button.TextContent == "View as");
        Assert.DoesNotContain(Row(page, "Gone").QuerySelectorAll("button"), button => button.TextContent == "View as");
        await Button(Row(page, "Bob"), "View as").ClickAsync(new MouseEventArgs());
        Assert.Equal("View the application as Bob", page.Find("#oe-identity-view-as").TextContent);
        await Button(page.Find("section.oe-identity-view-as"), "Cancel").ClickAsync(new MouseEventArgs());
        Assert.Empty(page.FindAll("#oe-identity-view-as"));
    }

    [Fact]
    public void Users_offers_no_view_as_when_the_server_turned_it_off()
    {
        var server = Serve(impersonation: false);
        var page = Render<AdminUsers>();

        page.WaitForAssertion(() => Assert.Equal(1, server.Count("GET features")));
        page.WaitForAssertion(() => Assert.Equal(3, page.FindAll("tbody tr").Count));
        Assert.DoesNotContain(page.FindAll("button"), button => button.TextContent == "View as");
    }

    [Fact]
    public async Task Organizations_offers_view_as_on_each_member_in_the_shown_organization()
    {
        Serve(impersonation: true);
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        await Button(Row(page, "Acme"), "Members").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));

        await Button(page.FindAll("li").Single(item => item.TextContent.Contains("Dan", StringComparison.Ordinal)), "View as").ClickAsync(new MouseEventArgs());
        Assert.Equal("View the application as Dan", page.Find("#oe-identity-view-as").TextContent);

        // Showing the members again closes the form.
        await Button(Row(page, "Acme"), "Members").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Empty(page.FindAll("#oe-identity-view-as")));
        await Button(page.FindAll("li").Single(item => item.TextContent.Contains("Carol", StringComparison.Ordinal)), "View as").ClickAsync(new MouseEventArgs());
        await Button(page.Find("section.oe-identity-view-as"), "Cancel").ClickAsync(new MouseEventArgs());
        Assert.Empty(page.FindAll("#oe-identity-view-as"));
    }

    [Fact]
    public void Organizations_offers_no_view_as_on_the_user_s_own_row()
    {
        Serve(impersonation: true, self: Carol.UserId.ToString());
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        Button(Row(page, "Acme"), "Members").Click();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));
        var item = page.FindAll("li").Single(entry => entry.TextContent.Contains("Dan", StringComparison.Ordinal));
        Assert.Contains(item.QuerySelectorAll("button"), button => button.TextContent == "View as");
        Assert.DoesNotContain(
            page.FindAll("li").Single(entry => entry.TextContent.Contains("Carol", StringComparison.Ordinal)).QuerySelectorAll("button"),
            button => button.TextContent == "View as");
    }

    [Fact]
    public void Organizations_offers_no_view_as_in_an_organization_the_user_does_not_manage()
    {
        var server = Serve(impersonation: true);
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        page.WaitForAssertion(() => Assert.Equal(1, server.Count("GET features")));
        Button(Row(page, "Globex"), "Members").Click();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));
        Assert.Equal("Members of Globex", page.Find("#oe-identity-members").TextContent);
        Assert.DoesNotContain(page.FindAll("button"), button => button.TextContent == "View as");
        Button(Row(page, "Acme"), "Members").Click();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li button").Count(button => button.TextContent == "View as")));
    }

    [Fact]
    public void Organizations_offers_no_view_as_to_a_manager_who_is_not_an_administrator_unless_the_server_allows_managers()
    {
        var server = Serve(impersonation: true, administrator: false);
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        page.WaitForAssertion(() => Assert.Equal(1, server.Count("GET features")));
        Button(Row(page, "Acme"), "Members").Click();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));
        Assert.DoesNotContain(page.FindAll("button"), button => button.TextContent == "View as");
    }

    [Fact]
    public void Organizations_offers_view_as_to_a_manager_who_is_not_an_administrator_when_the_server_allows_managers()
    {
        Serve(impersonation: true, administrator: false, managers: true);
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        Button(Row(page, "Acme"), "Members").Click();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li button").Count(button => button.TextContent == "View as")));
    }

    [Fact]
    public void Organizations_offers_no_view_as_when_the_server_turned_it_off()
    {
        var server = Serve(impersonation: false);
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        page.WaitForAssertion(() => Assert.Equal(1, server.Count("GET features")));
        Button(Row(page, "Acme"), "Members").Click();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));
        Assert.DoesNotContain(page.FindAll("button"), button => button.TextContent == "View as");
    }

    [Fact]
    public void The_audit_page_lists_each_record_with_how_it_ended()
    {
        ImpersonationRecord[] records =
        [
            Record("running", endedAt: null, reason: null, organization: null, ip: null),
            Record("stopped", Started.AddMinutes(5), ImpersonationEndReasons.Stopped, Acme.OrganizationId, "203.0.113.7"),
            Record("expired", Started.AddMinutes(30), ImpersonationEndReasons.Expired),
            Record("signed-out", Started.AddMinutes(1), ImpersonationEndReasons.SignedOut),
            Record("session", Started.AddMinutes(1), ImpersonationEndReasons.SessionEnded),
            Record("revoked", Started.AddMinutes(1), ImpersonationEndReasons.NoLongerAllowed),
            Record("replaced", Started.AddMinutes(1), ImpersonationEndReasons.Replaced),
            Record("disabled", Started.AddMinutes(1), ImpersonationEndReasons.Disabled),
            Record("newer", Started.AddMinutes(1), "a_newer_reason"),
            Record("no-reason", Started.AddMinutes(1), reason: null),
        ];
        Serve(impersonation: true, audit: () => FakeIdentityServer.Json(new PagedResult<ImpersonationRecord>(records, records.Length)));

        var page = Render<AdminImpersonations>();
        page.WaitForAssertion(() => Assert.Equal(records.Length, page.FindAll("tbody tr").Count));
        var rows = page.FindAll("tbody tr").Select(row => row.Children.Select(cell => cell.TextContent).ToArray()).ToList();

        Assert.Equal(["2026-03-02 09:00 UTC", "admin@example.test", "running@example.test", "None", Reason, "Unknown", "Running"], rows[0]);
        Assert.Equal([Acme.OrganizationId.ToString(), "203.0.113.7", "2026-03-02 09:05 UTC, stopped"], rows[1][3..].Where((_, index) => index != 1));
        Assert.Equal(
            ["time ran out", "signed out", "session ended", "no longer allowed", "replaced by another", "impersonation turned off", "a_newer_reason", "ended"],
            rows.Skip(2).Select(row => row[6].Split(", ")[1]));
        Assert.Equal("Records: 10.", page.Find("h1 ~ p ~ p").TextContent);
    }

    [Fact]
    public async Task The_audit_page_pages_and_shows_a_refusal()
    {
        var calls = 0;
        var server = Serve(impersonation: true, audit: () => ++calls == 1
            ? FakeIdentityServer.Json(new PagedResult<ImpersonationRecord>([Record("first", null, null)], 30))
            : FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = Render<AdminImpersonations>();
        page.WaitForAssertion(() => Assert.Single(page.FindAll("tbody tr")));
        Assert.True(Button(page.Find("nav"), "Previous").HasAttribute("disabled"));

        await Button(page.Find("nav"), "Next").ClickAsync(new MouseEventArgs());

        AssertAlert(page, "You do not have access to this action.");
        Assert.Contains($"GET {IdentityRoutes.Impersonations}?skip=25&take=25", server.Queries);
        Assert.Single(page.FindAll("tbody tr"));
        await Button(page.Find("nav"), "Previous").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Equal(2, server.Queries.Count(query => query == $"GET {IdentityRoutes.Impersonations}?skip=0&take=25")));
    }

    private const string Reason = "Ticket 7";

    private static ImpersonationRecord Record(
        string target, DateTimeOffset? endedAt, string? reason, Guid? organization = null, string? ip = null) =>
        new(Guid.NewGuid(), Guid.NewGuid(), "admin@example.test", Guid.NewGuid(), $"{target}@example.test", organization, Reason, ip,
            Started, Started.AddMinutes(30), endedAt, reason);

    private AdminPageServer Serve(
        bool impersonation, Func<HttpResponseMessage>? audit = null, string self = "admin", bool administrator = true, bool managers = false) =>
        AdminPageServer.Wire(this, (method, path) => path switch
        {
            IdentityRoutes.Features => FakeIdentityServer.Json(
                new IdentityFeatures(true, false, false, true, IdentityAuthorizationMode.Roles, true, 10, impersonation) { ImpersonationByOrganizationManagers = managers }),
            IdentityRoutes.Users => FakeIdentityServer.Json(new PagedResult<UserSummary>([Admin, Gone, Bob], 3)),
            IdentityRoutes.Roles => FakeIdentityServer.Json(new List<RoleSummary> { Reader }),
            IdentityRoutes.Organizations => FakeIdentityServer.Json(new List<OrganizationMembership> { Acme, Globex }),
            IdentityRoutes.Impersonations => audit!(),
            _ when path.EndsWith("/members", StringComparison.Ordinal) => FakeIdentityServer.Json(new List<OrganizationMemberSummary> { Carol, Dan }),
            _ => AdminPageServer.NotFound(),
        }, self, administrator);
}
