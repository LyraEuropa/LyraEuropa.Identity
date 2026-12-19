using Bunit;
using AngleSharp.Dom;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class AdminRolesPageTests : BunitContext
{
    private static readonly RoleSummary Editor = new(Guid.NewGuid(), "Editor", ["notes.read", "notes.write"]);

    private readonly List<RoleSummary> _roles = [Reader, Editor];

    [Fact]
    public void Roles_are_listed_with_their_permissions_and_the_form_offers_every_permission()
    {
        Serve();
        var page = Render<AdminRoles>();

        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        var rows = page.FindAll("tbody tr").Select(row => (row.Children[0].TextContent, row.Children[1].TextContent)).ToList();
        Assert.Equal([("Reader", "notes.read"), ("Editor", "notes.read, notes.write")], rows);
        Assert.Equal("New role", page.Find("#oe-identity-role-form").TextContent);
        Assert.Equal(["notes.read", "notes.write"], page.FindAll("fieldset label").Select(label => label.TextContent.Trim()));
        Assert.All(page.FindAll("fieldset input"), box => Assert.False(box.HasAttribute("checked")));
        Assert.DoesNotContain(page.FindAll("button"), button => button.TextContent == "Cancel");
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task Creating_a_role_sends_the_checked_permissions_in_order_then_resets_the_form_and_reloads()
    {
        var server = Serve();
        var page = RenderLoaded();

        await page.Find("#oe-identity-role-name").ChangeAsync(new ChangeEventArgs { Value = "Writer" });
        await Check(page, "notes.write", true);
        await Check(page, "notes.read", true);
        await Check(page, "notes.read", false);
        await Check(page, "notes.read", true);
        await page.Find("form").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Equal(3, page.FindAll("tbody tr").Count));
        var sent = AdminPageServer.Body<SaveRoleRequest>(Assert.Single(server.On(HttpMethod.Post, IdentityRoutes.Roles)));
        Assert.Equal("Writer", sent.Name);
        Assert.Equal(["notes.read", "notes.write"], sent.Permissions);
        Assert.Equal(string.Empty, page.Find("#oe-identity-role-name").GetAttribute("value"));
        Assert.All(page.FindAll("fieldset input"), box => Assert.False(box.HasAttribute("checked")));
        Assert.Equal(2, server.Count($"GET {IdentityRoutes.Roles}"));
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task A_permission_unchecked_before_saving_is_not_sent()
    {
        var server = Serve();
        var page = RenderLoaded();

        await page.Find("#oe-identity-role-name").ChangeAsync(new ChangeEventArgs { Value = "Nobody" });
        await Check(page, "notes.write", true);
        await Check(page, "notes.write", false);
        // A change event that carries no boolean (not a checkbox answer) counts as unchecked.
        await Box(page, "notes.read").TriggerEventAsync("onchange", new ChangeEventArgs { Value = "on" });
        await page.Find("form").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Single(server.On(HttpMethod.Post, IdentityRoutes.Roles)));
        Assert.Empty(AdminPageServer.Body<SaveRoleRequest>(server.On(HttpMethod.Post, IdentityRoutes.Roles)[0]).Permissions);
    }

    [Fact]
    public async Task Editing_a_role_fills_the_form_and_saving_puts_it_to_its_own_route()
    {
        var server = Serve();
        var page = RenderLoaded();

        await ClickRowButtonAsync(page, "Editor", "Edit");

        Assert.Equal("Edit Editor", page.Find("#oe-identity-role-form").TextContent);
        Assert.Equal("Editor", page.Find("#oe-identity-role-name").GetAttribute("value"));
        Assert.True(Box(page, "notes.read").HasAttribute("checked"));
        Assert.True(Box(page, "notes.write").HasAttribute("checked"));

        await Check(page, "notes.write", false);
        await page.Find("#oe-identity-role-name").ChangeAsync(new ChangeEventArgs { Value = "Proofreader" });
        await page.Find("form").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => Assert.Equal("New role", page.Find("#oe-identity-role-form").TextContent));
        var sent = Assert.Single(server.On(HttpMethod.Put, Route(Editor)));
        Assert.Equal("Proofreader", AdminPageServer.Body<SaveRoleRequest>(sent).Name);
        Assert.Equal(["notes.read"], AdminPageServer.Body<SaveRoleRequest>(sent).Permissions);
        Assert.Empty(server.On(HttpMethod.Post, IdentityRoutes.Roles));
        Assert.Contains(page.FindAll("tbody tr"), row => row.Children[0].TextContent == "Proofreader");
    }

    [Fact]
    public async Task Cancelling_an_edit_empties_the_form_and_goes_back_to_a_new_role()
    {
        Serve();
        var page = RenderLoaded();
        await ClickRowButtonAsync(page, "Reader", "Edit");

        await page.FindAll("button").Single(button => button.TextContent == "Cancel").ClickAsync(new MouseEventArgs());

        Assert.Equal("New role", page.Find("#oe-identity-role-form").TextContent);
        Assert.Equal(string.Empty, page.Find("#oe-identity-role-name").GetAttribute("value"));
        Assert.False(Box(page, "notes.read").HasAttribute("checked"));
        Assert.DoesNotContain(page.FindAll("button"), button => button.TextContent == "Cancel");
    }

    [Fact]
    public async Task A_refused_save_shows_the_reason_and_keeps_the_role_being_edited()
    {
        var server = Serve(save: () => FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed));
        var page = RenderLoaded();
        await ClickRowButtonAsync(page, "Reader", "Edit");

        await page.Find("form").SubmitAsync(new EventArgs());

        AssertAlert(page, "A field is missing or malformed.");
        Assert.Equal("Edit Reader", page.Find("#oe-identity-role-form").TextContent);
        Assert.Equal("Reader", page.Find("#oe-identity-role-name").GetAttribute("value"));
        Assert.Equal(1, server.Count($"GET {IdentityRoutes.Roles}"));
        Assert.Null(page.Find("button[type=submit]").GetAttribute("disabled"));
    }

    [Fact]
    public async Task While_a_save_is_pending_every_action_is_disabled()
    {
        var answer = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        Serve(pendingSave: answer.Task);
        var page = RenderLoaded();
        await page.Find("#oe-identity-role-name").ChangeAsync(new ChangeEventArgs { Value = "Writer" });

        var pending = page.Find("form").SubmitAsync(new EventArgs());

        page.WaitForAssertion(() => BusyButton.AssertBusy(page.Find("button[type=submit]")));
        Assert.All(page.FindAll("tbody button"), button => Assert.True(button.HasAttribute("disabled")));

        answer.SetResult(AdminPageServer.NoContent());
        await pending;

        page.WaitForAssertion(() => BusyButton.AssertIdle(page.Find("button[type=submit]")));
        Assert.All(page.FindAll("tbody button"), button => Assert.False(button.HasAttribute("disabled")));
    }

    [Fact]
    public async Task Deleting_a_role_calls_its_route_and_reloads_the_list()
    {
        var server = Serve();
        var page = RenderLoaded();

        await ClickRowButtonAsync(page, "Reader", "Delete");

        page.WaitForAssertion(() => Assert.Single(page.FindAll("tbody tr")));
        Assert.Single(server.On(HttpMethod.Delete, Route(Reader)));
        Assert.Equal("Editor", page.Find("tbody tr td").TextContent);
        Assert.Empty(page.FindAll("[role=alert]"));
    }

    [Fact]
    public async Task A_refused_delete_shows_the_reason_and_does_not_reload()
    {
        var server = Serve(delete: () => FakeIdentityServer.Problem(HttpStatusCode.NotFound, IdentityErrorCodes.NotFound));
        var page = RenderLoaded();

        await ClickRowButtonAsync(page, "Reader", "Delete");

        AssertAlert(page, "This item does not exist or is not visible to you.");
        Assert.Equal(2, page.FindAll("tbody tr").Count);
        Assert.Equal(1, server.Count($"GET {IdentityRoutes.Roles}"));
    }

    [Fact]
    public async Task A_list_that_fails_after_a_delete_keeps_the_roles_already_shown_and_says_why()
    {
        var lists = 0;
        Serve(list: () => ++lists == 1 ? null : FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = RenderLoaded();

        await ClickRowButtonAsync(page, "Reader", "Delete");

        AssertAlert(page, "You do not have access to this action.");
        Assert.Equal(2, page.FindAll("tbody tr").Count);
    }

    [Fact]
    public void A_refused_list_shows_no_table_and_no_permissions_but_says_why()
    {
        Serve(
            list: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden),
            permissions: () => FakeIdentityServer.Problem(HttpStatusCode.Forbidden, IdentityErrorCodes.Forbidden));
        var page = Render<AdminRoles>();

        AssertAlert(page, "You do not have access to this action.");
        Assert.Empty(page.FindAll("table"));
        Assert.Empty(page.FindAll("fieldset"));
        Assert.Equal("New role", page.Find("#oe-identity-role-form").TextContent);
    }

    private static IElement Box(IRenderedComponent<AdminRoles> page, string permission) =>
        page.FindAll("fieldset label").Single(label => label.TextContent.Trim() == permission).QuerySelector("input")!;

    // What the browser sends for a checkbox: the checked state as a boolean.
    private static Task Check(IRenderedComponent<AdminRoles> page, string permission, bool value) =>
        Box(page, permission).ChangeAsync(new ChangeEventArgs { Value = value });

    private IRenderedComponent<AdminRoles> RenderLoaded()
    {
        var page = Render<AdminRoles>();
        page.WaitForAssertion(() => Assert.Equal(2, page.FindAll("tbody tr").Count));
        return page;
    }

    private static Task ClickRowButtonAsync(IRenderedComponent<AdminRoles> page, string role, string action) =>
        RowButton(page, role, action).ClickAsync(new MouseEventArgs());

    private static IElement RowButton(IRenderedComponent<AdminRoles> page, string role, string action) =>
        page.FindAll("tbody tr").Single(row => row.Children[0].TextContent == role)
            .QuerySelectorAll("button").Single(button => button.TextContent == action);

    private static string Route(RoleSummary role) => IdentityRoutes.Role.Replace("{roleId}", role.Id.ToString(), StringComparison.Ordinal);

    private AdminPageServer Serve(
        Func<HttpResponseMessage>? save = null,
        Func<HttpResponseMessage>? delete = null,
        Func<HttpResponseMessage?>? list = null,
        Func<HttpResponseMessage>? permissions = null,
        Task<HttpResponseMessage>? pendingSave = null)
    {
        AdminPageServer? server = null;
        server = AdminPageServer.Wire(this, (method, path, _) =>
        {
            if (path == IdentityRoutes.Permissions)
            {
                return Task.FromResult(permissions?.Invoke() ?? FakeIdentityServer.Json(new List<string> { "notes.read", "notes.write" }));
            }

            if (path == IdentityRoutes.Roles)
            {
                return ServeRoles(server!, method, list, save, pendingSave);
            }

            return ServeRole(server!, method, path, save, delete);
        });
        return server;
    }

    private Task<HttpResponseMessage> ServeRoles(
        AdminPageServer server,
        HttpMethod method,
        Func<HttpResponseMessage?>? list,
        Func<HttpResponseMessage>? save,
        Task<HttpResponseMessage>? pendingSave)
    {
        if (method == HttpMethod.Get)
        {
            return Task.FromResult(list?.Invoke() ?? FakeIdentityServer.Json(_roles.ToList()));
        }

        if (method == HttpMethod.Post)
        {
            return pendingSave ?? Task.FromResult(save?.Invoke() ?? Created(server.On(HttpMethod.Post, IdentityRoutes.Roles)[^1]));
        }

        return Task.FromResult(AdminPageServer.NotFound());
    }

    private Task<HttpResponseMessage> ServeRole(
        AdminPageServer server,
        HttpMethod method,
        string path,
        Func<HttpResponseMessage>? save,
        Func<HttpResponseMessage>? delete)
    {
        var role = _roles.SingleOrDefault(candidate => path == Route(candidate));
        if (role is null)
        {
            return Task.FromResult(AdminPageServer.NotFound());
        }

        if (method == HttpMethod.Put)
        {
            return Task.FromResult(save?.Invoke() ?? Updated(role, server.On(HttpMethod.Put, path)[^1]));
        }

        if (method != HttpMethod.Delete)
        {
            return Task.FromResult(AdminPageServer.NotFound());
        }

        if (delete is not null)
        {
            return Task.FromResult(delete());
        }

        _roles.Remove(role);
        return Task.FromResult(AdminPageServer.NoContent());
    }

    private HttpResponseMessage Created(RecordedRequest request)
    {
        var body = AdminPageServer.Body<SaveRoleRequest>(request);
        var role = new RoleSummary(Guid.NewGuid(), body.Name, body.Permissions);
        _roles.Add(role);
        return FakeIdentityServer.Json(role, HttpStatusCode.Created);
    }

    private HttpResponseMessage Updated(RoleSummary role, RecordedRequest request)
    {
        var body = AdminPageServer.Body<SaveRoleRequest>(request);
        var updated = role with { Name = body.Name, Permissions = body.Permissions };
        _roles[_roles.IndexOf(role)] = updated;
        return FakeIdentityServer.Json(updated);
    }
}
