using Microsoft.AspNetCore.Builder;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// The organization owner role created at startup: refused when another role already holds its name, and kept when another instance
/// starting at the same moment created it first.
/// </summary>
public sealed class OwnerRoleStartupTests
{
    private const string BossEmail = "boss@example.test";
    private static readonly DateTime Earlier = new(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [Fact]
    public async Task Startup_refuses_an_owner_role_name_another_role_already_holds_and_leaves_that_role_unchanged()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = await BuildAsync(connection, new HostSettings());
        var existing = Guid.NewGuid();
        await WithDbAsync(app, db => AddRoleAsync(db, existing, isOwnerRole: false, TestAppEndpoints.ReportRead));

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains("'Owner'", failure.Message, StringComparison.Ordinal);
        Assert.Contains("LyraIdentityOptions.Organizations.OwnerRoleName", failure.Message, StringComparison.Ordinal);
        var roles = await WithDbAsync(app, db => db.Set<LyraRole>().AsNoTracking().ToListAsync(TestContext.Current.CancellationToken));
        var role = Assert.Single(roles);
        Assert.Equal((existing, false), (role.Id, role.IsOwnerRole));
        var permissions = await WithDbAsync(app, db => db.Set<LyraRolePermission>().Select(grant => grant.Permission).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal([TestAppEndpoints.ReportRead], permissions);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task Two_instances_starting_together_on_an_empty_database_keep_the_owner_role_the_first_one_saved()
    {
        var hook = new CommandHook();
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = await BuildAsync(connection, new HostSettings
        {
            Services = hook.Register,
            Identity = options =>
            {
                options.RegistrationOpen = false;
                options.BootstrapAdministrators.Add(BossEmail);
            },
        });
        await WithDbAsync(app, AddConfirmedBossAsync);
        var first = Guid.NewGuid();
        // The other instance saves the owner role after this one found none, before this one saves its own.
        hook.ArmBeforeTransaction(() => WithDbAsync(app, db => AddRoleAsync(db, first, isOwnerRole: true, IdentityPermissions.ManageOrganization)));

        await app.StartAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, hook.Fired);
        var owners = await WithDbAsync(app, db => db.Set<LyraRole>().Where(role => role.IsOwnerRole).Select(role => role.Id).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal([first], owners);
        var permissions = await WithDbAsync(app, db => db.Set<LyraRolePermission>().Select(grant => grant.Permission).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal([IdentityPermissions.ManageOrganization], permissions);
        // The rest of the startup still ran: the bootstrap address was promoted.
        Assert.True(await WithDbAsync(app, db => db.Set<LyraUser>().Where(user => user.Email == BossEmail).Select(user => user.IsAdministrator).SingleAsync(TestContext.Current.CancellationToken)));
        await app.StopAsync(TestContext.Current.CancellationToken);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task A_role_given_the_owner_role_name_while_the_startup_creates_it_stops_the_startup_with_the_conflict()
    {
        var hook = new CommandHook();
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = await BuildAsync(connection, new HostSettings { Services = hook.Register });
        var other = Guid.NewGuid();
        hook.ArmBeforeTransaction(() => WithDbAsync(app, db => AddRoleAsync(db, other, isOwnerRole: false, TestAppEndpoints.ReportRead)));

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Equal(1, hook.Fired);
        Assert.Contains("LyraIdentityOptions.Organizations.OwnerRoleName", failure.Message, StringComparison.Ordinal);
        var roles = await WithDbAsync(app, db => db.Set<LyraRole>().AsNoTracking().ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal((other, false), (Assert.Single(roles).Id, roles[0].IsOwnerRole));
        await app.DisposeAsync();
    }

    [Fact]
    public async Task An_owner_role_the_database_refuses_for_another_reason_stops_the_startup_with_the_database_error()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = await BuildAsync(connection, new HostSettings());
        // The application's database refuses the row for a reason of its own, not the unique role name.
        await WithDbAsync(app, db => db.Database.ExecuteSqlRawAsync(
            "CREATE TRIGGER refuse_roles BEFORE INSERT ON identity_roles BEGIN SELECT RAISE(ABORT, 'refused by the application'); END;",
            TestContext.Current.CancellationToken));

        await Assert.ThrowsAsync<DbUpdateException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Empty(await WithDbAsync(app, db => db.Set<LyraRole>().ToListAsync(TestContext.Current.CancellationToken)));
        await app.DisposeAsync();
    }

    // Builds a host with organizations on over a created, empty schema, without starting it.
    private static async Task<WebApplication> BuildAsync(SqliteConnection connection, HostSettings settings)
    {
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        var identity = settings.Identity;
        var app = IdentityTestHost.Build(
            new HostSettings
            {
                Services = settings.Services,
                Identity = options =>
                {
                    options.Organizations.Enabled = true;
                    identity?.Invoke(options);
                },
            },
            connection,
            new FakeTimeProvider(new DateTimeOffset(2026, 3, 2, 9, 0, 0, TimeSpan.Zero)),
            null);
        await WithDbAsync(app, db => db.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken));
        return app;
    }

    private static async Task<T> WithDbAsync<T>(WebApplication app, Func<TestDbContext, Task<T>> action)
    {
        await using var scope = app.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<TestDbContext>());
    }

    private static Task<int> AddRoleAsync(TestDbContext db, Guid id, bool isOwnerRole, string permission)
    {
        db.Set<LyraRole>().Add(new LyraRole { Id = id, Name = "Owner", IsOwnerRole = isOwnerRole, CreatedAt = Earlier });
        db.Set<LyraRolePermission>().Add(new LyraRolePermission { RoleId = id, Permission = permission });
        return db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static Task<int> AddConfirmedBossAsync(TestDbContext db)
    {
        db.Set<LyraUser>().Add(new LyraUser
        {
            Id = Guid.NewGuid(),
            Email = BossEmail,
            NormalizedEmail = Internal.InputRules.NormalizeEmail(BossEmail),
            DisplayName = "Boss",
            EmailConfirmed = true,
            CreatedAt = Earlier,
        });
        return db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }
}
