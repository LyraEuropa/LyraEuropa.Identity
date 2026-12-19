namespace LyraEuropa.Identity.Tests;

/// <summary>The unique slug of a new organization: the first free suffix, read in one statement, and the creations that race for it.</summary>
public sealed class OrganizationSlugTests
{
    [Fact]
    public async Task Organizations_sharing_a_name_take_the_first_free_suffix_in_the_same_number_of_statements()
    {
        var counter = new CommandCounter();
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true, Services = counter.Register });
        var owner = await host.SignInAsync("slugs@example.test");
        await host.CreateOrganizationAsync(owner, "Same");
        await host.CreateOrganizationAsync(owner, "Same Corp");

        counter.Reset();
        var second = await host.CreateOrganizationAsync(owner, "Same");
        var statementsForTheSecond = counter.Commands.Count;
        var third = await host.CreateOrganizationAsync(owner, "Same");
        counter.Reset();
        var fourth = await host.CreateOrganizationAsync(owner, "Same");

        Assert.Equal(["same-2", "same-3", "same-4"], new[] { second.Slug, third.Slug, fourth.Slug });
        Assert.Equal(statementsForTheSecond, counter.Commands.Count);
    }

    [Fact]
    public async Task A_suffix_after_a_slug_of_100_characters_still_fits_the_stored_slug()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true });
        var owner = await host.SignInAsync("long@example.test");
        var name = new string('a', 100);

        var first = await host.CreateOrganizationAsync(owner, name);
        var second = await host.CreateOrganizationAsync(owner, name);

        Assert.Equal(name, first.Slug);
        Assert.Equal($"{name}-2", second.Slug);
        var stored = await host.WithDbAsync(db => db.Set<LyraOrganization>().Where(row => row.Id == second.Id).Select(row => row.Slug).SingleAsync(TestContext.Current.CancellationToken));
        Assert.Equal(second.Slug, stored);
        // SQLite does not enforce the column length, so the slug is checked against the length the model declares.
        var maxLength = await host.WithDbAsync(db => Task.FromResult(db.Model.FindEntityType(typeof(LyraOrganization))!.FindProperty(nameof(LyraOrganization.Slug))!.GetMaxLength()));
        Assert.NotNull(maxLength);
        Assert.True(second.Slug.Length <= maxLength, $"{second.Slug.Length} characters for a column of {maxLength}");
    }

    [Fact]
    public async Task A_creation_whose_slug_another_request_saved_first_takes_the_next_free_slug()
    {
        var hook = new CommandHook();
        await using var host = await StartWithHookAsync(hook);
        var (alice, bob) = await SignInAliceAndBobAsync(host);
        HttpResponseMessage? rival = null;
        // Bob creates the same name after Alice's creation chose its slug, before it saves.
        hook.ArmBeforeTransaction(async () => rival = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Raced"), bob.AccessToken));

        var response = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Raced"), alice.AccessToken);

        Assert.Equal(1, hook.Fired);
        var created = await ReadAsync<OrganizationSummary>(response);
        Assert.NotNull(rival);
        Assert.Equal("raced", (await ReadAsync<OrganizationSummary>(rival)).Slug);
        Assert.Equal("raced-2", created.Slug);
        var mine = await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, alice.AccessToken));
        var membership = Assert.Single(mine);
        Assert.Equal(created.Id, membership.OrganizationId);
        Assert.Equal(["Owner"], membership.Roles);
        Assert.Equal(2, await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().CountAsync(TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_creation_that_loses_its_slug_three_times_in_a_row_answers_too_many_requests_and_creates_nothing()
    {
        var hook = new CommandHook();
        await using var host = await StartWithHookAsync(hook);
        var (alice, bob) = await SignInAliceAndBobAsync(host);
        var rivals = 0;
        // Before each attempt of Alice saves, Bob saves the same name first, so every slug Alice chose is taken.
        async Task RivalAsync()
        {
            await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Busy"), bob.AccessToken));
            if (++rivals < 3)
            {
                hook.ArmBeforeTransaction(RivalAsync);
            }
        }

        hook.ArmBeforeTransaction(RivalAsync);

        var response = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Busy"), alice.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests);
        Assert.Equal(3, hook.Fired);
        var slugs = await host.WithDbAsync(db => db.Set<LyraOrganization>().OrderBy(row => row.Slug).Select(row => row.Slug).ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["busy", "busy-2", "busy-3"], slugs);
        Assert.Empty(await ReadAsync<List<OrganizationMembership>>(await host.GetAsync(IdentityRoutes.Organizations, alice.AccessToken)));
        Assert.False(await host.WithDbAsync(db => db.Set<LyraUserRole>().AnyAsync(assignment => assignment.UserId == alice.UserId, TestContext.Current.CancellationToken)));
    }

    [Fact]
    public async Task A_creation_the_database_refuses_for_another_reason_fails_and_creates_nothing()
    {
        await using var host = await StartAsync(new HostSettings
        {
            Identity = options => options.Organizations.Enabled = true,
            // The application's database refuses the row for a reason of its own, not the unique slug.
            Seed = db => db.Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER refuse_organizations BEFORE INSERT ON identity_organizations BEGIN SELECT RAISE(ABORT, 'refused by the application'); END;"),
        });
        var owner = await host.SignInAsync("refused@example.test");

        var response = await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest("Refused"), owner.AccessToken);

        // The failure is not mistaken for a taken slug: it surfaces as a server error (the development exception page here).
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Contains(nameof(DbUpdateException), body, StringComparison.Ordinal);
        Assert.Equal(0, await host.WithDbAsync(db => db.Set<LyraOrganizationMember>().CountAsync(TestContext.Current.CancellationToken)));
    }

    private static Task<IdentityTestHost> StartWithHookAsync(CommandHook hook) =>
        StartAsync(new HostSettings { Identity = options => options.Organizations.Enabled = true, Services = hook.Register });

    private static async Task<(TestSession Alice, TestSession Bob)> SignInAliceAndBobAsync(IdentityTestHost host) =>
        (await host.SignInAsync("alice@example.test"), await host.SignInAsync("bob@example.test"));
}
