using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>The organization worked in, when the user leaves it or chooses none.</summary>
public sealed class OrganizationsSelectionTests : BunitContext
{
    private static readonly Guid Me = Guid.NewGuid();
    private static readonly Guid Other = Guid.NewGuid();
    private static readonly OrganizationMembership Atelier = new(Guid.NewGuid(), "Atelier", "atelier", ["owner"]);
    private static readonly OrganizationMembership Bureau = new(Guid.NewGuid(), "Bureau", "bureau", ["owner"]);

    private readonly List<OrganizationMembership> _mine = [Atelier, Bureau];
    private readonly HashSet<Guid> _removed = [];

    [Fact]
    public void Leaving_the_organization_worked_in_clears_the_selection_and_reloads_the_list()
    {
        var server = Serve();
        var page = Render<Organizations>();
        WorkIn(page, Atelier);

        RemoveFrom(page, Atelier, "Ada");

        page.WaitForAssertion(() => Assert.Equal(["Bureau"], page.FindAll("tbody td:first-child").Select(cell => cell.TextContent)));
        Assert.Null(Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Empty(page.FindAll("#oe-identity-members"));
        Assert.Empty(page.FindAll("[role=alert]"));
        var reload = server.Requests.Last(request => request.Method == HttpMethod.Get && request.Path.EndsWith("/organizations", StringComparison.Ordinal));
        Assert.Null(reload.Organization);
    }

    [Fact]
    public void Leaving_another_organization_keeps_the_selection()
    {
        Serve();
        var page = Render<Organizations>();
        WorkIn(page, Atelier);

        RemoveFrom(page, Bureau, "Ada");

        page.WaitForAssertion(() => Assert.Equal(["Atelier"], page.FindAll("tbody td:first-child").Select(cell => cell.TextContent)));
        Assert.Equal(Atelier.OrganizationId, Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Empty(page.FindAll("#oe-identity-members"));
    }

    [Fact]
    public void Leaving_an_organization_while_none_is_selected_reloads_the_list_and_selects_nothing()
    {
        Serve();
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));

        RemoveFrom(page, Bureau, "Ada");

        page.WaitForAssertion(() => Assert.Equal(["Atelier"], page.FindAll("tbody td:first-child").Select(cell => cell.TextContent)));
        Assert.Null(Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Empty(page.FindAll("#oe-identity-members"));
    }

    [Fact]
    public void Removing_another_member_keeps_the_members_shown_and_the_selection()
    {
        var server = Serve();
        var page = Render<Organizations>();
        WorkIn(page, Atelier);

        RemoveFrom(page, Atelier, "Bob");

        page.WaitForAssertion(() => Assert.Equal(["Ada (ada@example.test) owner Remove"], page.FindAll("#oe-identity-members + ul li").Select(item => Normalize(item.TextContent))));
        Assert.Equal(Atelier.OrganizationId, Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Equal(2, page.FindAll("tbody tr").Count);
        Assert.Equal(1, server.CountFor("/organizations"));
    }

    [Fact]
    public void A_refused_removal_shows_the_reason_and_keeps_everything()
    {
        Serve(refuseRemoval: true);
        var page = Render<Organizations>();
        WorkIn(page, Atelier);

        RemoveFrom(page, Atelier, "Ada");

        AssertAlert(page, "An organization keeps at least one owner.");
        Assert.Equal(Atelier.OrganizationId, Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Equal(2, page.FindAll("#oe-identity-members + ul li").Count);
        Assert.Equal(2, page.FindAll("tbody tr").Count);
    }

    [Fact]
    public void Work_in_no_organization_is_offered_only_while_one_is_selected()
    {
        var server = Serve();
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        Assert.Empty(page.FindAll("button.oe-identity-organization-none"));
        WorkIn(page, Atelier);

        page.Find("button.oe-identity-organization-none").Click();

        page.WaitForAssertion(() => Assert.Empty(page.FindAll("button.oe-identity-organization-none")));
        Assert.Null(Services.GetRequiredService<CurrentOrganization>().Id);
        Assert.Empty(page.FindAll("tr[aria-current]"));
        Assert.Equal(2, server.CountFor("/organizations"));
    }

    private static string Normalize(string text) => string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static void WorkIn(IRenderedComponent<Organizations> page, OrganizationMembership organization)
    {
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        Row(page, organization).QuerySelectorAll("button").Single(button => button.TextContent == "Work in it").Click();
        page.WaitForAssertion(() => Assert.Equal("true", Row(page, organization).GetAttribute("aria-current")));
    }

    private static void RemoveFrom(IRenderedComponent<Organizations> page, OrganizationMembership organization, string member)
    {
        Row(page, organization).QuerySelectorAll("button").Single(button => button.TextContent == "Members").Click();
        page.WaitForElement("#oe-identity-members");
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("#oe-identity-members + ul li").Count));
        page.FindAll("#oe-identity-members + ul li").Single(item => item.TextContent.Contains(member, StringComparison.Ordinal)).QuerySelector("button")!.Click();
    }

    private static AngleSharp.Dom.IElement Row(IRenderedComponent<Organizations> page, OrganizationMembership organization) =>
        page.FindAll("tbody tr").Single(row => row.Children[0].TextContent == organization.Name);

    private FakeIdentityServer Serve(bool refuseRemoval = false)
    {
        var token = TestTokens.For(Me.ToString(), "Ada", "ada@example.test");
        var server = new FakeIdentityServer((request, _) => Task.FromResult(Answer(request)));
        PageServer.Attach(this, server);
        return server;

        HttpResponseMessage Answer(HttpRequestMessage request)
        {
            var path = request.RequestUri!.AbsolutePath;
            var selected = request.Headers.TryGetValues(IdentityRoutes.OrganizationHeader, out var header) ? Guid.Parse(header.Single()) : (Guid?)null;
            lock (_mine)
            {
                // What the server's organization check does: a header naming an organization the user left is refused.
                if (selected is { } id && _mine.TrueForAll(organization => organization.OrganizationId != id))
                {
                    return FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
                }

                if (path == "/api/identity/session/refresh")
                {
                    return FakeIdentityServer.Json(new AccessTokenResponse(token, DateTimeOffset.UtcNow.AddMinutes(15)));
                }

                if (path == "/api/identity/organizations")
                {
                    return FakeIdentityServer.Json(_mine.ToList());
                }

                var organization = _mine.Find(candidate => path.StartsWith($"/api/identity/organizations/{candidate.OrganizationId}/members", StringComparison.Ordinal));
                if (organization is null)
                {
                    // The members of an organization the user left are no longer visible to them.
                    return FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden);
                }

                if (request.Method == HttpMethod.Delete && refuseRemoval)
                {
                    return FakeIdentityServer.Problem(HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner);
                }

                if (request.Method == HttpMethod.Delete)
                {
                    var userId = Guid.Parse(path[(path.LastIndexOf('/') + 1)..]);
                    _removed.Add(userId);
                    if (userId == Me)
                    {
                        _mine.Remove(organization);
                    }

                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                }

                List<OrganizationMemberSummary> members =
                [
                    new(Me, "ada@example.test", "Ada", ["owner"]),
                    new(Other, "bob@example.test", "Bob", ["member"]),
                ];
                return FakeIdentityServer.Json(members.Where(member => !_removed.Contains(member.UserId)).ToList());
            }
        }
    }
}
