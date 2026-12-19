using Bunit;
using AngleSharp.Dom;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class AdminUsersPageActionsTests : BunitContext
{
    private static readonly UserSummary Ada = new(
        Guid.NewGuid(), "ada@example.test", "Ada", EmailConfirmed: true, IsDisabled: true, IsAdministrator: true, TwoFactorEnabled: false, Created,
        new DateTimeOffset(2026, 3, 4, 10, 30, 0, TimeSpan.FromHours(2)));
    private static readonly RoleSummary Editor = new(Guid.NewGuid(), "Editor", ["notes.read", "notes.write"]);

    [Fact]
    public void The_last_sign_in_is_shown_in_utc_or_as_never()
    {
        Serve();
        var page = Render<AdminUsers>();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        Assert.Equal(["2026-03-04 08:30 UTC", "Never"], page.FindAll("tbody tr").Select(row => row.Children[3].TextContent));
        Assert.Equal("2 users.", page.Find("h1 ~ p").TextContent);
        Assert.Equal(["Enable", "Disable"], page.FindAll("tbody tr").Select(row => row.Children[4].QuerySelector("button")!.TextContent));
    }

    [Fact]
    public async Task Disabling_an_active_account_posts_to_its_disable_route_says_so_and_reloads()
    {
        var server = Serve();
        var page = Opened();

        await Button(Row(page, "Bob"), "Disable").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => Assert.Equal("Account disabled; its sessions are closed.", page.Find("[role=status]").TextContent));
        Assert.Single(server.On(HttpMethod.Post, UserRoute(IdentityRoutes.UserDisable, Bob)));
        page.WaitForAssertion(() => Assert.Equal(2, server.Queries.Count(query => query.StartsWith($"GET {IdentityRoutes.Users}?", StringComparison.Ordinal))));
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task Enabling_a_disabled_account_posts_to_its_enable_route_and_says_so()
    {
        var server = Serve();
        var page = Opened();

        await Button(Row(page, "Ada"), "Enable").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => Assert.Equal("Account enabled.", page.Find("[role=status]").TextContent));
        Assert.Single(server.On(HttpMethod.Post, UserRoute(IdentityRoutes.UserEnable, Ada)));
        Assert.Empty(server.On(HttpMethod.Post, UserRoute(IdentityRoutes.UserDisable, Ada)));
    }

    [Fact]
    public async Task The_administrator_flag_is_given_with_a_post_and_taken_with_a_delete()
    {
        var server = Serve();
        var page = Opened();

        await Button(Row(page, "Bob"), "Make administrator").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Single(server.On(HttpMethod.Post, UserRoute(IdentityRoutes.UserAdministrator, Bob))));
        page.WaitForAssertion(() => Assert.Equal("Administrator flag changed.", page.Find("[role=status]").TextContent));

        await Button(Row(page, "Ada"), "Remove administrator").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Single(server.On(HttpMethod.Delete, UserRoute(IdentityRoutes.UserAdministrator, Ada))));
        Assert.Empty(server.On(HttpMethod.Delete, UserRoute(IdentityRoutes.UserAdministrator, Bob)));
    }

    [Fact]
    public async Task A_refused_action_shows_the_reason_clears_the_previous_status_and_does_not_reload()
    {
        var server = Serve(act: () => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        var page = Opened();
        await Button(Row(page, "Bob"), "Send a reset link").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Equal("A reset link was sent to bob@example.test.", page.Find("[role=status]").TextContent));

        await Button(Row(page, "Ada"), "Remove administrator").ClickAsync(new MouseEventArgs());

        AssertAlert(page, "A field is missing or malformed.");
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Single(server.Queries, query => query.StartsWith($"GET {IdentityRoutes.Users}?", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_reset_link_the_server_refuses_shows_the_reason_and_no_status()
    {
        var server = Serve(reset: () => FakeIdentityServer.Problem(HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests));
        var page = Opened();

        await Button(Row(page, "Ada"), "Send a reset link").ClickAsync(new MouseEventArgs());

        AssertAlert(page, "Too many requests. Wait a moment and try again.");
        Assert.Empty(page.FindAll("[role=status]"));
        Assert.Single(server.On(HttpMethod.Post, UserRoute(IdentityRoutes.UserPasswordReset, Ada)));
    }

    [Fact]
    public async Task A_list_that_fails_after_an_action_keeps_the_users_already_shown()
    {
        var lists = 0;
        Serve(list: () => ++lists == 1 ? null : FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = Opened();

        await Button(Row(page, "Bob"), "Disable").ClickAsync(new MouseEventArgs());

        AssertAlert(page, "You do not have access to this action.");
        Assert.Equal(["Ada", "Bob"], page.FindAll("tbody tr").Select(row => row.Children[0].TextContent));
        Assert.Equal("Account disabled; its sessions are closed.", page.Find("[role=status]").TextContent);
    }

    [Fact]
    public async Task Searching_starts_again_from_the_first_page_with_the_text_in_the_query()
    {
        var server = Serve(total: 60);
        var page = Opened();
        await Pager(page, "Next").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.Contains($"GET {IdentityRoutes.Users}?skip=25&take=25", server.Queries));

        await page.Find("#oe-identity-user-search").ChangeAsync(new ChangeEventArgs { Value = "ada lovelace" });
        await page.Find("form[role=search]").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Contains($"GET {IdentityRoutes.Users}?skip=0&take=25&search=ada%20lovelace", server.Queries));
        Assert.Equal($"GET {IdentityRoutes.Users}?skip=0&take=25", server.Queries.First());
    }

    [Fact]
    public async Task Paging_moves_by_one_page_and_disables_the_ends()
    {
        var server = Serve(total: 60);
        var page = Opened();

        Assert.True(Pager(page, "Previous").HasAttribute("disabled"));
        Assert.False(Pager(page, "Next").HasAttribute("disabled"));

        await Pager(page, "Next").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.False(Pager(page, "Previous").HasAttribute("disabled")));
        await Pager(page, "Next").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.True(Pager(page, "Next").HasAttribute("disabled")));
        await Pager(page, "Previous").ClickAsync(new MouseEventArgs());
        page.WaitForAssertion(() => Assert.False(Pager(page, "Next").HasAttribute("disabled")));

        var skips = server.Queries.Where(query => query.StartsWith($"GET {IdentityRoutes.Users}?", StringComparison.Ordinal)).ToList();
        Assert.Equal(
            ["skip=0", "skip=25", "skip=50", "skip=25"],
            skips.Select(query => query.Split('?')[1].Split('&')[0]));
    }

    [Fact]
    public async Task While_a_page_loads_every_action_is_disabled()
    {
        var answer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        var lists = 0;
        Serve(total: 60, pendingList: () => ++lists == 2 ? answer.Task : null);
        var page = Opened();

        var pending = Pager(page, "Next").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("form[role=search] button")));
        Assert.All(page.FindAll("button"), button => Assert.True(button.HasAttribute("disabled")));

        answer.SetResult(FakeIdentityServer.Json(new PagedResult<UserSummary>([Ada, Bob], 60)));
        await pending;

        page.WaitForAssertion(() => BusyButton.AssertIdle(page.Find("form[role=search] button")));
        Assert.False(Pager(page, "Previous").HasAttribute("disabled"));
    }

    [Fact]
    public async Task The_role_choice_lists_every_role_and_the_buttons_wait_for_a_choice()
    {
        var server = Serve();
        var page = Opened();

        await Button(Row(page, "Ada"), "Roles").ClickAsync(new MouseEventArgs());

        Assert.Equal("Application-wide role of Ada", page.WaitForElement("#oe-identity-user-roles").TextContent);
        Assert.Equal(
            ["Choose a role", "Reader (notes.read)", "Editor (notes.read, notes.write)"],
            page.FindAll("#oe-identity-user-role option").Select(option => option.TextContent));
        Assert.True(RoleButton(page, "Give the role").HasAttribute("disabled"));
        Assert.True(RoleButton(page, "Take the role away").HasAttribute("disabled"));

        await page.Find("#oe-identity-user-role").ChangeAsync(new ChangeEventArgs { Value = Editor.Id.ToString() });
        await RoleButton(page, "Take the role away").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => Assert.Equal("Role taken away from ada@example.test.", page.Find("[role=status]").TextContent));
        var sent = AdminPageServer.Body<AssignRoleRequest>(Assert.Single(server.On(HttpMethod.Delete, IdentityRoutes.RoleAssignments)));
        Assert.Equal(new AssignRoleRequest(Ada.Id, Editor.Id, null), sent);
    }

    [Fact]
    public async Task While_a_role_is_given_both_role_buttons_are_disabled()
    {
        var answer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(pendingAssign: answer.Task);
        var page = Opened();
        await Button(Row(page, "Bob"), "Roles").ClickAsync(new MouseEventArgs());
        await page.Find("#oe-identity-user-role").ChangeAsync(new ChangeEventArgs { Value = Reader.Id.ToString() });
        Assert.False(RoleButton(page, "Give the role").HasAttribute("disabled"));

        var pending = RoleButton(page, "Give the role").ClickAsync(new MouseEventArgs());

        page.WaitForAssertion(() => Assert.True(RoleButton(page, "Give the role").HasAttribute("disabled")));
        Assert.True(RoleButton(page, "Take the role away").HasAttribute("disabled"));

        answer.SetResult(AdminPageServer.NoContent());
        await pending;

        Assert.Equal("Role given to bob@example.test.", page.Find("[role=status]").TextContent);
        Assert.False(RoleButton(page, "Give the role").HasAttribute("disabled"));
        Assert.False(RoleButton(page, "Take the role away").HasAttribute("disabled"));
    }

    [Fact]
    public async Task Roles_that_cannot_be_listed_give_the_reason_and_no_role_choice()
    {
        Serve(roles: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = Opened();

        AssertAlert(page, "You do not have access to this action.");
        await Button(Row(page, "Ada"), "Roles").ClickAsync(new MouseEventArgs());

        Assert.Empty(page.FindAll("#oe-identity-user-roles"));
    }

    [Fact]
    public void A_refused_user_list_keeps_its_own_reason_over_the_roles_one()
    {
        Serve(
            list: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden),
            roles: () => FakeIdentityServer.Problem(HttpStatusCode.NotFound, IdentityErrorCodes.NotFound));
        var page = Render<AdminUsers>();

        AssertAlert(page, "You do not have access to this action.");
        Assert.Empty(page.FindAll("table"));
        Assert.Empty(page.FindAll("nav"));
    }

    private IRenderedComponent<AdminUsers> Opened()
    {
        var page = Render<AdminUsers>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        return page;
    }

    private static IElement Pager(IRenderedComponent<AdminUsers> page, string text) => Button(page.Find("nav"), text);

    private static IElement RoleButton(IRenderedComponent<AdminUsers> page, string text) =>
        Button(page.Find("section[aria-labelledby=oe-identity-user-roles]"), text);

    private static string UserRoute(string template, UserSummary user) =>
        template.Replace("{userId}", user.Id.ToString(), StringComparison.Ordinal);

    private AdminPageServer Serve(
        int total = 2,
        Func<HttpResponseMessage?>? list = null,
        Func<Task<HttpResponseMessage>?>? pendingList = null,
        Func<HttpResponseMessage>? roles = null,
        Func<HttpResponseMessage>? act = null,
        Func<HttpResponseMessage>? reset = null,
        Task<HttpResponseMessage>? pendingAssign = null) =>
        AdminPageServer.Wire(this, (method, path, _) =>
        {
            if (path == IdentityRoutes.Users && method == HttpMethod.Get)
            {
                return pendingList?.Invoke()
                    ?? Task.FromResult(list?.Invoke() ?? FakeIdentityServer.Json(new PagedResult<UserSummary>([Ada, Bob], total)));
            }

            if (path == IdentityRoutes.Roles)
            {
                return Task.FromResult(roles?.Invoke() ?? FakeIdentityServer.Json(new List<RoleSummary> { Reader, Editor }));
            }

            if (path == IdentityRoutes.RoleAssignments)
            {
                return pendingAssign ?? Task.FromResult(AdminPageServer.NoContent());
            }

            var user = new[] { Ada, Bob }.SingleOrDefault(candidate => path.StartsWith($"{IdentityRoutes.Users}/{candidate.Id}/", StringComparison.Ordinal));
            if (user is null)
            {
                return Task.FromResult(AdminPageServer.NotFound());
            }

            if (path.EndsWith("/password-reset", StringComparison.Ordinal))
            {
                return Task.FromResult(reset?.Invoke() ?? new HttpResponseMessage(HttpStatusCode.Accepted));
            }

            return Task.FromResult(act?.Invoke() ?? FakeIdentityServer.Json(user));
        });
}
