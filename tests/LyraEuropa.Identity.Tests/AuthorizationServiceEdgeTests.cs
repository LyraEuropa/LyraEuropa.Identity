using Microsoft.Extensions.Logging;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The permission decision an application asks for directly (<see cref="IIdentityAuthorization"/>), on the cases the HTTP pipeline stops
/// before: an unknown or disabled user, and a permission key the application never declared. Also the key rules of the registry.
/// </summary>
public sealed class AuthorizationServiceEdgeTests
{
    [Fact]
    public async Task An_unknown_user_holds_no_permission_even_when_the_mode_grants_every_declared_one()
    {
        await using var host = await StartAsync();

        Assert.False(await HasPermissionAsync(host, Guid.NewGuid(), TestAppEndpoints.ReportRead));
    }

    [Fact]
    public async Task A_disabled_user_loses_a_permission_their_role_still_grants()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var admin = await host.SignInAdministratorAsync();
        var user = await host.RegisterAsync("reader@example.test");
        var role = await host.CreateRoleAsync(admin, "Readers", TestAppEndpoints.ReportRead);
        await host.AssignAsync(admin, user.Id, role.Id);
        var before = await HasPermissionAsync(host, user.Id, TestAppEndpoints.ReportRead);

        await host.WithDbAsync(db => db.Set<LyraUser>().Where(candidate => candidate.Id == user.Id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(candidate => candidate.IsDisabled, true), TestContext.Current.CancellationToken));

        Assert.True(before);
        Assert.False(await HasPermissionAsync(host, user.Id, TestAppEndpoints.ReportRead));
    }

    [Fact]
    public async Task A_permission_that_was_never_declared_is_refused_and_logged_while_a_declared_one_is_granted()
    {
        var logs = new CapturingLoggerProvider();
        await using var host = await StartAsync(new HostSettings { Services = services => services.AddSingleton<ILoggerProvider>(logs) });
        var user = await host.RegisterAsync("member@example.test");

        var declared = await HasPermissionAsync(host, user.Id, TestAppEndpoints.ReportRead);
        var undeclared = await HasPermissionAsync(host, user.Id, "invoice.delete");

        Assert.True(declared);
        Assert.False(undeclared);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning && entry.Message.Contains("invoice.delete", StringComparison.Ordinal));
        Assert.Contains("never declared", warning.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_administrator_holds_even_an_undeclared_permission()
    {
        await using var host = await StartAsync();
        var admin = await host.SignInAdministratorAsync();

        Assert.True(await HasPermissionAsync(host, admin.UserId, "invoice.delete"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("project read")]
    [InlineData("project.read\t")]
    public void The_registry_refuses_a_blank_key_or_a_key_with_white_space(string key)
    {
        var registry = new IdentityPermissionRegistry();

        var error = Assert.Throws<ArgumentException>(() => registry.Declare("project.read", key));

        Assert.Equal("permissionKeys", error.ParamName);
        Assert.DoesNotContain(key, registry.Keys);
    }

    [Fact]
    public void The_registry_accepts_a_key_of_200_characters_and_refuses_one_of_201()
    {
        var registry = new IdentityPermissionRegistry();
        var longest = new string('k', 200);

        registry.Declare(longest);
        var error = Assert.Throws<ArgumentException>(() => registry.Declare(longest + "k"));

        Assert.True(registry.IsDeclared(longest));
        Assert.Equal("permissionKeys", error.ParamName);
        Assert.False(registry.IsDeclared(longest + "k"));
    }

    [Fact]
    public void The_registry_declares_the_built_in_key_and_never_a_null_one()
    {
        var registry = new IdentityPermissionRegistry();

        Assert.True(registry.IsDeclared(IdentityPermissions.ManageOrganization));
        Assert.False(registry.IsDeclared(null));
        Assert.False(registry.IsDeclared("project.read"));
        Assert.Throws<ArgumentNullException>(() => registry.Declare(null!));
    }

    private static async Task<bool> HasPermissionAsync(IdentityTestHost host, Guid userId, string permission)
    {
        await using var scope = host.App.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IIdentityAuthorization>()
            .HasPermissionAsync(userId, permission, cancellationToken: TestContext.Current.CancellationToken);
    }
}
