using Bunit;
using AngleSharp.Dom;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class OrganizationsPageTests : BunitContext
{
    private static readonly OrganizationMembership Acme = new(Guid.NewGuid(), "Acme", "acme", ["owner"]);
    private static readonly OrganizationMembership Globex = new(Guid.NewGuid(), "Globex", "globex", ["reader", "writer"]);
    private static readonly OrganizationMemberSummary Ada = new(Guid.NewGuid(), "ada@example.test", "Ada", ["owner"]);
    private static readonly OrganizationMemberSummary Bob = new(Guid.NewGuid(), "bob@example.test", "Bob", []);

    private readonly List<OrganizationMembership> _mine = [Acme, Globex];
    private readonly List<OrganizationMemberSummary> _members = [Ada];

    [Fact]
    public void A_user_without_organization_is_told_so_and_sees_no_table()
    {
        _mine.Clear();
        Serve();
        var page = Render<Organizations>();

        page.WaitForAssertion(() => Assert.Equal("You belong to no organization yet.", page.Find("h1 + p").TextContent));
        Assert.Empty(page.FindAll("table"));
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public void Each_organization_shows_its_roles_and_none_is_current_before_a_choice()
    {
        Serve();
        var page = Render<Organizations>();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        var rows = page.FindAll("tbody tr").Select(row => (row.Children[0].TextContent, row.Children[1].TextContent)).ToList();
        Assert.Equal([("Acme", "owner"), ("Globex", "reader, writer")], rows);
        Assert.All(page.FindAll("tbody tr"), row => Assert.False(row.HasAttribute("aria-current")));
        Assert.All(page.FindAll("tbody tr"), row => Assert.False(Button(row, "Work in it").HasAttribute("disabled")));
        Assert.Empty(page.FindAll("#oe-identity-members"));
    }

    [Fact]
    public async Task Working_in_an_organization_marks_its_row_and_sends_it_with_the_next_calls()
    {
        var server = Serve();
        var current = Services.GetRequiredService<CurrentOrganization>();
        var page = RenderLoaded();

        await Button(Row(page, "Globex"), "Work in it").ClickAsync(new MouseEventArgs());

        Assert.Equal(Globex.OrganizationId, current.Id);
        Assert.Equal("true", Row(page, "Globex").GetAttribute("aria-current"));
        Assert.True(Button(Row(page, "Globex"), "Work in it").HasAttribute("disabled"));
        Assert.False(Row(page, "Acme").HasAttribute("aria-current"));
        Assert.False(Button(Row(page, "Acme"), "Work in it").HasAttribute("disabled"));

        await OpenMembersOfAcmeAsync(page);

        page.WaitForAssertion(() => Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme))));
        Assert.Equal(Globex.OrganizationId.ToString(), server.On(HttpMethod.Get, MembersRoute(Acme))[0].Organization);
    }

    [Fact]
    public async Task Members_of_an_organization_are_listed_with_their_roles()
    {
        _members.Add(Bob);
        Serve();
        var page = RenderLoaded();

        await OpenMembersOfAcmeAsync(page);

        page.WaitForAssertion(() => Assert.Equal("Members of Acme", page.Find("#oe-identity-members").TextContent));
        var members = page.FindAll("li").Select(item => string.Join(' ', item.TextContent.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))).ToList();
        Assert.Equal(["Ada (ada@example.test) owner Remove", "Bob (bob@example.test) Remove"], members);
    }

    [Fact]
    public async Task Members_the_server_refuses_to_show_give_the_reason_and_no_member_section()
    {
        Serve(members: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = RenderLoaded();

        await OpenMembersOfAcmeAsync(page);

        AssertAlert(page, "You do not have access to this action.");
        Assert.Empty(page.FindAll("#oe-identity-members"));
        Assert.Empty(page.FindAll("#oe-identity-member-email"));
    }

    [Fact]
    public async Task Adding_a_member_sends_the_address_clears_the_field_and_reloads_the_members()
    {
        var server = Serve();
        var page = await OpenMembersOfAcme();

        await page.Find("#oe-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "bob@example.test" });
        await page.Find("#oe-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("li").Count));
        var sent = AdminPageServer.Body<AddOrganizationMemberRequest>(Assert.Single(server.On(HttpMethod.Post, MembersRoute(Acme))));
        Assert.Equal("bob@example.test", sent.Email);
        Assert.Empty(sent.RoleIds);
        Assert.Equal(string.Empty, page.Find("#oe-identity-member-email").GetAttribute("value"));
        Assert.Equal(2, server.On(HttpMethod.Get, MembersRoute(Acme)).Count);
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Equal("If an account uses bob@example.test, it is now a member of Acme.", page.Find("[role=status]").TextContent);
    }

    [Fact]
    public async Task An_address_no_account_uses_gets_the_same_answer_and_the_reloaded_list_shows_nobody_new()
    {
        var server = Serve(add: AdminPageServer.NoContent);
        var page = await OpenMembersOfAcme();

        await page.Find("#oe-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "nobody@example.test" });
        await page.Find("#oe-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Equal("If an account uses nobody@example.test, it is now a member of Acme.", page.Find("[role=status]").TextContent));
        Assert.Empty(page.FindAll("[role=alert]"));
        Assert.Single(page.FindAll("li"));
        Assert.Equal(2, server.On(HttpMethod.Get, MembersRoute(Acme)).Count);
    }

    [Fact]
    public async Task A_refused_addition_shows_the_error_keeps_the_address_and_no_status()
    {
        var server = Serve(add: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = await OpenMembersOfAcme();

        await page.Find("#oe-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "carol@example.test" });
        await page.Find("#oe-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.NotEmpty(page.FindAll("[role=alert]")));
        Assert.Equal("carol@example.test", page.Find("#oe-identity-member-email").GetAttribute("value"));
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Single(page.FindAll("li"));
        Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme)));
    }

    [Fact]
    public async Task Removing_a_member_calls_its_route_and_reloads_the_members()
    {
        _members.Add(Bob);
        var server = Serve();
        var page = await OpenMembersOfAcme();

        await Button(page.FindAll("li").Single(item => item.TextContent.Contains("Bob", StringComparison.Ordinal)), "Remove").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => Assert.Single(page.FindAll("li")));
        Assert.Single(server.On(HttpMethod.Delete, MemberRoute(Acme, Bob)));
        Assert.Contains("Ada", page.Find("li").TextContent, StringComparison.Ordinal);
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task The_last_owner_cannot_be_removed_and_the_page_says_why()
    {
        var server = Serve(remove: () => FakeIdentityServer.Problem(HttpStatusCode.Conflict, IdentityErrorCodes.LastOwner));
        var page = await OpenMembersOfAcme();

        await Button(page.Find("li"), "Remove").ClickAsync(new MouseEventArgs());

        AssertAlert(page, "An organization keeps at least one owner.");
        Assert.Single(page.FindAll("li"));
        Assert.Single(server.On(HttpMethod.Delete, MemberRoute(Acme, Ada)));
        Assert.Single(server.On(HttpMethod.Get, MembersRoute(Acme)));
        Assert.False(Button(page.Find("li"), "Remove").HasAttribute("disabled"));
    }

    [Fact]
    public async Task While_a_member_is_added_the_member_actions_are_disabled()
    {
        var answer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(pendingAdd: answer.Task);
        var page = await OpenMembersOfAcme();
        await page.Find("#oe-identity-member-email").ChangeAsync(new ChangeEventArgs { Value = "bob@example.test" });

        var pending = page.Find("#oe-identity-member-email").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.True(Button(page.Find("li"), "Remove").HasAttribute("disabled")));
        Assert.All(page.FindAll("button[type=submit]"), BusyButton.AssertBusy);

        answer.SetResult(AdminPageServer.NoContent());
        await pending;

        page.WaitForAssertion(() => Assert.False(Button(page.Find("li"), "Remove").HasAttribute("disabled")));
        Assert.All(page.FindAll("button[type=submit]"), BusyButton.AssertIdle);
    }

    [Fact]
    public async Task Creating_an_organization_sends_its_name_clears_the_field_and_reloads_the_list()
    {
        _mine.Clear();
        var server = Serve();
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal("You belong to no organization yet.", page.Find("h1 + p").TextContent));

        await page.Find("#oe-identity-organization-name").ChangeAsync(new ChangeEventArgs { Value = "Initech" });
        await page.Find("#oe-identity-organization-name").Closest("form")!.SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Single(page.FindAll("tbody tr")));
        Assert.Equal("Initech", AdminPageServer.Body<CreateOrganizationRequest>(Assert.Single(server.On(HttpMethod.Post, IdentityRoutes.Organizations))).Name);
        Assert.Equal(("Initech", "owner"), (page.Find("tbody td").TextContent, page.FindAll("tbody td")[1].TextContent));
        Assert.Equal(string.Empty, page.Find("#oe-identity-organization-name").GetAttribute("value"));
        Assert.Equal(2, server.Count($"GET {IdentityRoutes.Organizations}"));
    }

    [Fact]
    public async Task A_refused_creation_shows_the_reason_and_keeps_the_name()
    {
        var server = Serve(create: () => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        var page = RenderLoaded();

        await page.Find("#oe-identity-organization-name").ChangeAsync(new ChangeEventArgs { Value = "?" });
        await page.Find("#oe-identity-organization-name").Closest("form")!.SubmitAsync(new EventArgs());

        AssertAlert(page, "A field is missing or malformed.");
        Assert.Equal("?", page.Find("#oe-identity-organization-name").GetAttribute("value"));
        Assert.Equal(1, server.Count($"GET {IdentityRoutes.Organizations}"));
    }

    [Fact]
    public async Task A_list_that_fails_after_a_creation_keeps_the_organizations_already_shown()
    {
        var lists = 0;
        Serve(list: () => ++lists == 1 ? null : FakeIdentityServer.Problem(HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests));
        var page = RenderLoaded();

        await page.Find("#oe-identity-organization-name").ChangeAsync(new ChangeEventArgs { Value = "Initech" });
        await page.Find("#oe-identity-organization-name").Closest("form")!.SubmitAsync(new EventArgs());

        AssertAlert(page, "Too many requests. Wait a moment and try again.");
        Assert.Equal(["Acme", "Globex"], page.FindAll("tbody tr").Select(row => row.Children[0].TextContent));
    }

    [Fact]
    public void A_refused_list_shows_no_organization_but_says_why()
    {
        Serve(list: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.FeatureDisabled));
        var page = Render<Organizations>();

        AssertAlert(page, "This feature is turned off.");
        Assert.Empty(page.FindAll("table"));
        Assert.DoesNotContain(page.FindAll("p"), paragraph => paragraph.TextContent == "You belong to no organization yet.");
    }

    private IRenderedComponent<Organizations> RenderLoaded()
    {
        var page = Render<Organizations>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        return page;
    }

    private static Task OpenMembersOfAcmeAsync(IRenderedComponent<Organizations> page) =>
        Button(Row(page, "Acme"), "Members").ClickAsync(new MouseEventArgs());

    private async Task<IRenderedComponent<Organizations>> OpenMembersOfAcme()
    {
        var page = RenderLoaded();
        await OpenMembersOfAcmeAsync(page);
        page.WaitForElement("#oe-identity-member-email");
        return page;
    }

    private static string MembersRoute(OrganizationMembership organization) =>
        IdentityRoutes.OrganizationMembers.Replace("{organizationId}", organization.OrganizationId.ToString(), StringComparison.Ordinal);

    private static string MemberRoute(OrganizationMembership organization, OrganizationMemberSummary member) =>
        IdentityRoutes.OrganizationMember.Replace("{organizationId}", organization.OrganizationId.ToString(), StringComparison.Ordinal)
            .Replace("{userId}", member.UserId.ToString(), StringComparison.Ordinal);

    private AdminPageServer Serve(
        Func<HttpResponseMessage?>? list = null,
        Func<HttpResponseMessage>? create = null,
        Func<HttpResponseMessage>? members = null,
        Func<HttpResponseMessage>? add = null,
        Func<HttpResponseMessage>? remove = null,
        Task<HttpResponseMessage>? pendingAdd = null)
    {
        AdminPageServer? server = null;
        server = AdminPageServer.Wire(this, (method, path, _) =>
        {
            if (path == IdentityRoutes.Organizations)
            {
                return ServeOrganizations(server!, method, list, create);
            }

            if (path == MembersRoute(Acme))
            {
                return ServeMembers(server!, method, path, members, add, pendingAdd);
            }

            return ServeMember(method, path, remove);
        });
        return server;
    }

    private Task<HttpResponseMessage> ServeOrganizations(
        AdminPageServer server,
        HttpMethod method,
        Func<HttpResponseMessage?>? list,
        Func<HttpResponseMessage>? create)
    {
        if (method == HttpMethod.Get)
        {
            return Task.FromResult(list?.Invoke() ?? FakeIdentityServer.Json(_mine.ToList()));
        }

        if (method == HttpMethod.Post)
        {
            return Task.FromResult(create?.Invoke() ?? CreatedFrom(server.On(HttpMethod.Post, IdentityRoutes.Organizations)[^1]));
        }

        return Task.FromResult(AdminPageServer.NotFound());
    }

    private Task<HttpResponseMessage> ServeMembers(
        AdminPageServer server,
        HttpMethod method,
        string path,
        Func<HttpResponseMessage>? members,
        Func<HttpResponseMessage>? add,
        Task<HttpResponseMessage>? pendingAdd)
    {
        if (method == HttpMethod.Get)
        {
            return Task.FromResult(members?.Invoke() ?? FakeIdentityServer.Json(_members.ToList()));
        }

        if (method == HttpMethod.Post)
        {
            return pendingAdd ?? Task.FromResult(add?.Invoke() ?? Added(server.On(HttpMethod.Post, path)[^1]));
        }

        return Task.FromResult(AdminPageServer.NotFound());
    }

    private Task<HttpResponseMessage> ServeMember(HttpMethod method, string path, Func<HttpResponseMessage>? remove)
    {
        var member = _members.SingleOrDefault(candidate => path == MemberRoute(Acme, candidate));
        if (member is null || method != HttpMethod.Delete)
        {
            return Task.FromResult(AdminPageServer.NotFound());
        }

        if (remove is not null)
        {
            return Task.FromResult(remove());
        }

        _members.Remove(member);
        return Task.FromResult(AdminPageServer.NoContent());
    }

    private HttpResponseMessage CreatedFrom(RecordedRequest request)
    {
        var name = AdminPageServer.Body<CreateOrganizationRequest>(request).Name;
        var created = new OrganizationSummary(Guid.NewGuid(), name, name.ToLowerInvariant(), DateTimeOffset.UnixEpoch);
        _mine.Add(new OrganizationMembership(created.Id, created.Name, created.Slug, ["owner"]));
        return FakeIdentityServer.Json(created, HttpStatusCode.Created);
    }

    private HttpResponseMessage Added(RecordedRequest request)
    {
        var email = AdminPageServer.Body<AddOrganizationMemberRequest>(request).Email;
        _members.Add(new OrganizationMemberSummary(Guid.NewGuid(), email, email.Split('@')[0], []));
        return AdminPageServer.NoContent();
    }
}
