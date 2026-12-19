using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Endpoints of a pretend application, protected the way an application would protect its own.</summary>
public static class TestAppEndpoints
{
    public const string ReportRead = "report.read";
    public const string ProjectRead = "project.read";

    public static void Map(WebApplication app)
    {
        app.MapGet("/app/reports", () => Results.Ok("reports")).RequireIdentityPermission(ReportRead);

        // Data of the current organization only: the isolation the application builds on ICurrentOrganization.
        app.MapGet("/app/org-projects", async (ICurrentOrganization organization, TestDbContext db) =>
                Results.Ok(await db.Projects.Where(project => project.OrganizationId == organization.Id).Select(project => project.Name).ToListAsync()))
            .RequireIdentityPermission(ProjectRead);

        app.MapGet("/app/projects/{id}", async (string id, ClaimsPrincipal user, IAuthorizationService authorization) =>
            {
                var result = await authorization.AuthorizeAsync(user, new IdentityResource("project", id), new IdentityPermissionRequirement(ProjectRead));
                return result.Succeeded ? Results.Ok(id) : Results.Forbid();
            })
            .RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);

        // One project checked on the resource with its organization, the way an application names who owns a resource.
        app.MapGet("/app/org-projects/{id}", async (string id, ClaimsPrincipal user, IAuthorizationService authorization, TestDbContext db) =>
            {
                var project = await db.Projects.FirstOrDefaultAsync(candidate => candidate.Id == id);
                if (project is null)
                {
                    return Results.NotFound();
                }

                var resource = new IdentityResource("project", id, project.OrganizationId);
                var result = await authorization.AuthorizeAsync(user, resource, new IdentityPermissionRequirement(ProjectRead));
                return result.Succeeded ? Results.Ok(project.Name) : Results.Forbid();
            })
            .RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);

        app.MapGet("/app/current-organization", (ICurrentOrganization organization) => Results.Ok(organization.Id?.ToString() ?? "none"))
            .RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);
    }
}
