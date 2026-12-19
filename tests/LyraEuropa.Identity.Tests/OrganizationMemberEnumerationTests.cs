namespace LyraEuropa.Identity.Tests;

/// <summary>
/// Adding a member by address answers the same whether or not an account uses that address, so the add route is no way to learn which
/// addresses have an account. Every refusal that does not depend on the account (the caller's rights, the roles, the address format) comes
/// before the account is looked up.
/// </summary>
public sealed class OrganizationMemberEnumerationTests
{
    [Fact]
    public async Task Adding_an_unknown_an_unconfirmed_or_an_existing_address_gets_the_same_answer()
    {
        await using var host = await StartAsync(RolesWithRequiredConfirmation());
        var owner = await host.ConfirmedSignInAsync("owner@example.test");
        var bob = await host.ConfirmedSignInAsync("bob@example.test");
        await host.RegisterAsync("unproved@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var members = AdminActions.Members(organization.Id);

        string[] answers =
        [
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, []), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", []), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("unproved@example.test", []), owner.AccessToken)),
            await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest(bob.Email, []), owner.AccessToken)),
        ];

        Assert.Equal("204 ", Assert.Single(answers.Distinct(StringComparer.Ordinal)));
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));
        Assert.Equal(["bob@example.test", "owner@example.test"], listed.Select(member => member.Email));
    }

    [Fact]
    public async Task Refusals_that_do_not_depend_on_the_account_answer_the_same_for_an_unknown_and_an_existing_address()
    {
        await using var host = await StartAsync(Roles());
        var (admin, owner, bob, organization) = await host.SetUpTeamAsync();
        await host.SignInAsync("carol@example.test");
        var members = AdminActions.Members(organization.Id);
        var manager = await host.CreateRoleAsync(admin, "Manager", IdentityPermissions.ManageOrganization);
        var ownerRole = (await ReadAsync<List<RoleSummary>>(await host.GetAsync(IdentityRoutes.Roles, admin.AccessToken))).Single(role => role.Name == "Owner");
        await host.AddMemberAsync(owner, organization.Id, bob.Email, manager.Id);
        var unknownRole = Guid.NewGuid();

        async Task<(string Unknown, string Existing)> BothAsync(TestSession caller, params Guid[] roleIds) =>
            (await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("nobody@example.test", roleIds), caller.AccessToken)),
                await AnswerAsync(await host.PostAsync(members, new AddOrganizationMemberRequest("carol@example.test", roleIds), caller.AccessToken)));

        var withUnknownRole = await BothAsync(owner, unknownRole);
        var ownerByManager = await BothAsync(bob, ownerRole.Id);

        Assert.Equal(withUnknownRole.Unknown, withUnknownRole.Existing);
        Assert.StartsWith("404 ", withUnknownRole.Unknown, StringComparison.Ordinal);
        Assert.Contains("No such role.", withUnknownRole.Unknown, StringComparison.Ordinal);
        Assert.Equal(ownerByManager.Unknown, ownerByManager.Existing);
        Assert.StartsWith("403 ", ownerByManager.Unknown, StringComparison.Ordinal);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(members, owner.AccessToken));
        Assert.DoesNotContain("carol@example.test", listed.Select(member => member.Email));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"email":"not-an-address","roleIds":[]}""")]
    [InlineData("""{"roleIds":[]}""")]
    public async Task Adding_a_member_without_a_valid_address_is_a_validation_failure_and_adds_nobody(string json)
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("owner@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");

        var response = await host.SendJsonAsync(HttpMethod.Post, AdminActions.Members(organization.Id), json, owner.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        var listed = await ReadAsync<List<OrganizationMemberSummary>>(await host.GetAsync(AdminActions.Members(organization.Id), owner.AccessToken));
        Assert.Equal([owner.UserId], listed.Select(member => member.UserId));
    }

    private static async Task<string> AnswerAsync(HttpResponseMessage response) =>
        $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";

    private static HostSettings Roles() => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };

    private static HostSettings RolesWithRequiredConfirmation() => new()
    {
        WithEmailSender = true,
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };
}
