namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>What an administrator does through the API in the authorization tests.</summary>
public static class AdminActions
{
    public static async Task<RoleSummary> CreateRoleAsync(this IdentityTestHost host, TestSession admin, string name, params string[] permissions) =>
        await ReadAsync<RoleSummary>(await host.PostAsync(IdentityRoutes.Roles, new SaveRoleRequest(name, permissions), admin.AccessToken));

    public static async Task AssignAsync(this IdentityTestHost host, TestSession admin, Guid userId, Guid roleId, Guid? organizationId = null)
    {
        var response = await host.PostAsync(IdentityRoutes.RoleAssignments, new AssignRoleRequest(userId, roleId, organizationId), admin.AccessToken);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    public static async Task<OrganizationSummary> CreateOrganizationAsync(this IdentityTestHost host, TestSession owner, string name) =>
        await ReadAsync<OrganizationSummary>(await host.PostAsync(IdentityRoutes.Organizations, new CreateOrganizationRequest(name), owner.AccessToken));

    public static async Task AddProjectAsync(this IdentityTestHost host, Guid organizationId, string name) =>
        await host.WithDbAsync(async db =>
        {
            db.Projects.Add(new TestProject { Id = name, OrganizationId = organizationId, Name = name });
            return await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        });

    public static string Members(Guid organizationId) =>
        IdentityRoutes.OrganizationMembers.Replace("{organizationId}", organizationId.ToString(), StringComparison.Ordinal);
}
