namespace LyraEuropa.Identity.Tests;

/// <summary>Refusals of the resource grant administration: wrong mode, malformed grant, unknown user.</summary>
public sealed class ResourceGrantValidationTests
{
    [Fact]
    public async Task Every_grant_route_answers_feature_disabled_outside_the_resource_permissions_mode()
    {
        await using var host = await StartAsync(new HostSettings { Identity = options => options.AuthorizationMode = IdentityAuthorizationMode.Roles });
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var grant = new ResourcePermissionGrant(bob.UserId, "project", "p1", TestAppEndpoints.ProjectRead);

        var listed = await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={bob.UserId}", admin.AccessToken);
        var granted = await host.PostAsync(IdentityRoutes.ResourcePermissions, grant, admin.AccessToken);
        var revoked = await host.SendAsync(HttpMethod.Delete, IdentityRoutes.ResourcePermissions, grant, admin.AccessToken);

        await AssertProblemAsync(listed, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
        await AssertProblemAsync(granted, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
        await AssertProblemAsync(revoked, HttpStatusCode.BadRequest, IdentityErrorCodes.FeatureDisabled);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.GetAsync("/app/projects/p1", bob.AccessToken)).StatusCode);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("""{"userId":"USER","resourceType":" ","resourceId":"p1","permission":"project.read"}""")]
    [InlineData("""{"userId":"USER","resourceId":"p1","permission":"project.read"}""")]
    [InlineData("""{"userId":"USER","resourceType":"LONGTYPE","resourceId":"p1","permission":"project.read"}""")]
    [InlineData("""{"userId":"USER","resourceType":"project","resourceId":"","permission":"project.read"}""")]
    [InlineData("""{"userId":"USER","resourceType":"project","resourceId":"LONGID","permission":"project.read"}""")]
    public async Task A_grant_without_a_valid_resource_is_refused_for_granting_and_revoking(string json)
    {
        await using var host = await StartResourcePermissionsAsync();
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var body = json.Replace("USER", bob.UserId.ToString(), StringComparison.Ordinal)
            .Replace("LONGTYPE", new string('t', 101), StringComparison.Ordinal)
            .Replace("LONGID", new string('i', 201), StringComparison.Ordinal);

        var granted = await host.SendJsonAsync(HttpMethod.Post, IdentityRoutes.ResourcePermissions, body, admin.AccessToken);
        var revoked = await host.SendJsonAsync(HttpMethod.Delete, IdentityRoutes.ResourcePermissions, body, admin.AccessToken);

        await AssertProblemAsync(granted, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        await AssertProblemAsync(revoked, HttpStatusCode.BadRequest, IdentityErrorCodes.ValidationFailed);
        Assert.Empty(await ReadAsync<List<ResourcePermissionGrant>>(await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={bob.UserId}", admin.AccessToken)));
    }

    [Fact]
    public async Task A_grant_at_the_maximum_lengths_is_stored()
    {
        await using var host = await StartResourcePermissionsAsync();
        var (admin, bob) = await host.SignInAdministratorAndBobAsync();
        var grant = new ResourcePermissionGrant(bob.UserId, new string('t', 100), new string('i', 200), TestAppEndpoints.ProjectRead);

        var granted = await host.PostAsync(IdentityRoutes.ResourcePermissions, grant, admin.AccessToken);

        Assert.Equal(HttpStatusCode.NoContent, granted.StatusCode);
        Assert.Equal(grant, Assert.Single(await ReadAsync<List<ResourcePermissionGrant>>(await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={bob.UserId}", admin.AccessToken))));
    }

    [Fact]
    public async Task A_grant_to_an_unknown_user_answers_not_found_and_stores_nothing()
    {
        await using var host = await StartResourcePermissionsAsync();
        var admin = await host.SignInAdministratorAsync();
        var unknown = Guid.NewGuid();

        var response = await host.PostAsync(IdentityRoutes.ResourcePermissions, new ResourcePermissionGrant(unknown, "project", "p1", TestAppEndpoints.ProjectRead), admin.AccessToken);

        await AssertProblemAsync(response, HttpStatusCode.NotFound, IdentityErrorCodes.NotFound);
        Assert.Empty(await ReadAsync<List<ResourcePermissionGrant>>(await host.GetAsync($"{IdentityRoutes.ResourcePermissions}?userId={unknown}", admin.AccessToken)));
    }

    private static Task<IdentityTestHost> StartResourcePermissionsAsync() =>
        StartAsync(new HostSettings { Identity = options => options.AuthorizationMode = IdentityAuthorizationMode.ResourcePermissions });
}
