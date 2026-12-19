using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Organization plumbing on its less travelled paths: the organization header on a request with no signed-in user, the owner role found
/// at a restart, the serialized work joining a transaction already open, and the slug built from a name.
/// </summary>
public sealed class OrganizationInternalsEdgeTests
{
    private const string AnonymousOrganizationRoute = "/app/anonymous-organization";

    [Fact]
    public async Task A_request_without_a_valid_token_keeps_no_organization_whatever_its_header_says()
    {
        await using var host = await StartAsync(OrganizationsWithAnonymousProbe());
        var alice = await host.SignInAsync("alice@example.test");
        var organization = await host.CreateOrganizationAsync(alice, "Alice Corp");

        var member = await ReadAsync<string>(await host.SendAsync(HttpMethod.Get, AnonymousOrganizationRoute, accessToken: alice.AccessToken, organization: organization.Id));
        var anonymous = await ReadAsync<string>(await host.SendAsync(HttpMethod.Get, AnonymousOrganizationRoute, organization: organization.Id));
        var forged = await ReadAsync<string>(await host.SendAsync(HttpMethod.Get, AnonymousOrganizationRoute, accessToken: "not-a-token", organization: organization.Id));

        Assert.Equal(organization.Id.ToString(), member);
        Assert.Equal("none", anonymous);
        Assert.Equal("none", forged);
    }

    [Fact]
    public async Task At_a_restart_the_existing_owner_role_is_kept_and_no_second_one_is_created()
    {
        var existing = Guid.NewGuid();
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options => options.Organizations.Enabled = true,
            Seed = async db =>
            {
                db.Set<LyraRole>().Add(new LyraRole { Id = existing, Name = "Founders", IsOwnerRole = true, CreatedAt = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc) });
                await db.SaveChangesAsync(TestContext.Current.CancellationToken);
            },
        });
        var owner = await host.SignInAsync("owner@example.test");

        var organization = await host.CreateOrganizationAsync(owner, "Owned");

        var ownerRoles = await host.WithDbAsync(db => db.Set<LyraRole>().Where(role => role.IsOwnerRole).Select(role => role.Id).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal([existing], ownerRoles);
        Assert.True(await host.WithDbAsync(db => db.Set<LyraUserRole>().AnyAsync(
            assignment => assignment.UserId == owner.UserId && assignment.OrganizationId == organization.Id && assignment.RoleId == existing,
            TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task Serialized_work_joins_a_transaction_already_open_so_the_caller_decides_the_commit()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true });
        var owner = await host.SignInAsync("owner@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Before");

        await using (var scope = host.App.Services.CreateAsyncScope())
        {
            var context = scope.ServiceProvider.GetRequiredService<TestDbContext>();
            var db = scope.ServiceProvider.GetRequiredService<IdentityDb>();
            var outer = await context.Database.BeginTransactionAsync(TestContext.Current.CancellationToken);
            await using (outer)
            {
                var result = await db.SerializedForOrganizationAsync(
                    organization.Id,
                    token => context.Set<LyraOrganization>().Where(row => row.Id == organization.Id)
                        .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.Name, "Inside"), token),
                    TestContext.Current.CancellationToken);

                Assert.Equal(1, result);
                Assert.Same(outer, context.Database.CurrentTransaction);
                await outer.RollbackAsync(TestContext.Current.CancellationToken);
            }
        }

        var name = await host.WithDbAsync(db => db.Set<LyraOrganization>().Where(row => row.Id == organization.Id).Select(row => row.Name).SingleAsync(TestContext.Current.CancellationToken));
        Assert.Equal("Before", name);
    }

    [Theory]
    [InlineData("Alice Corp", "alice-corp")]
    [InlineData("  --Équipe   Nord!!  ", "equipe-nord")]
    [InlineData("a&&b", "a-b")]
    [InlineData("Ça va", "ca-va")]
    [InlineData("!!!", "organization")]
    [InlineData("日本", "organization")]
    [InlineData("", "organization")]
    public void A_slug_keeps_ascii_letters_and_digits_separated_by_single_dashes(string name, string expected)
    {
        Assert.Equal(expected, Slugs.From(name));
    }

    [Fact]
    public void A_slug_is_cut_at_100_characters_without_a_trailing_dash()
    {
        Assert.Equal(new string('a', 100), Slugs.From(new string('a', 150)));
        Assert.Equal(new string('a', 99), Slugs.From(new string('a', 99) + " bcd"));
        Assert.Equal(new string('a', 100), Slugs.From(new string('a', 100)));
    }

    [Fact]
    public async Task An_organization_named_with_symbols_only_gets_the_default_slug()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true });
        var owner = await host.SignInAsync("owner@example.test");

        var organization = await host.CreateOrganizationAsync(owner, "+++");

        Assert.Equal("organization", organization.Slug);
    }

    private static HostSettings OrganizationsWithAnonymousProbe() => new()
    {
        Identity = options => options.Organizations.Enabled = true,
        Map = app => app.MapGet(AnonymousOrganizationRoute, (ICurrentOrganization organization) => Results.Ok(organization.Id?.ToString() ?? "none")),
    };
}
