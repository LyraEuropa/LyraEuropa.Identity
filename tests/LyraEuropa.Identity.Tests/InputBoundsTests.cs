namespace LyraEuropa.Identity.Tests;

public sealed class InputBoundsTests
{
    [Fact]
    public async Task Adding_a_member_with_more_than_fifty_roles_is_refused_before_any_lookup()
    {
        await using var host = await StartAsync(Roles());
        var owner = await host.SignInAsync("owner@example.test");
        await host.SignInAsync("bob@example.test");
        var organization = await host.CreateOrganizationAsync(owner, "Team");
        var roleIds = Enumerable.Range(0, 51).Select(_ => Guid.NewGuid()).ToList();

        var response = await host.PostAsync(AdminActions.Members(organization.Id), new AddOrganizationMemberRequest("bob@example.test", roleIds), owner.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
    }

    [Fact]
    public async Task An_oversized_e_mail_address_at_sign_in_answers_like_wrong_credentials()
    {
        await using var host = await StartAsync();

        var response = await host.PostAsync(IdentityRoutes.Login, new LoginRequest(new string('a', 5000) + "@example.test", "any-password-1"));

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, IdentityErrorCodes.InvalidCredentials);
    }

    private static HostSettings Roles() => new()
    {
        Identity = options =>
        {
            options.Organizations.Enabled = true;
            options.AuthorizationMode = IdentityAuthorizationMode.Roles;
        },
    };
}
