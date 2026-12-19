using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Demo;

/// <summary>Permission keys declared by the demo.</summary>
public static class DemoPermissions
{
    public const string Read = "notes.read";

    public const string Write = "notes.write";
}

/// <summary>The demo's own API: notes of the current organization, protected by permissions, and the demo outbox.</summary>
public static class DemoEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/api/notes", async (ICurrentOrganization organization, DemoDbContext db) =>
                await db.Notes.Where(note => note.OrganizationId == organization.Id).OrderBy(note => note.Title)
                    .Select(note => new NoteView(note.Id, note.Title)).ToListAsync())
            .RequireIdentityPermission(DemoPermissions.Read);

        app.MapPost("/api/notes", async (NoteView request, ICurrentOrganization organization, ClaimsPrincipal user, DemoDbContext db) =>
            {
                var note = new DemoNote
                {
                    Id = Guid.NewGuid(),
                    OrganizationId = organization.Id,
                    AuthorId = user.GetIdentityUserId()!.Value,
                    Title = request.Title.Trim(),
                };
                db.Notes.Add(note);
                await db.SaveChangesAsync();
                return Results.Ok(new NoteView(note.Id, note.Title));
            })
            .RequireIdentityPermission(DemoPermissions.Write);

        // One note, checked on the resource itself: a grant on this note opens it without any role.
        app.MapGet("/api/notes/{id:guid}", async (Guid id, ClaimsPrincipal user, IAuthorizationService authorization, DemoDbContext db) =>
            {
                // The note's organization travels with the resource, so a note of another organization is refused.
                var note = await db.Notes.FirstOrDefaultAsync(candidate => candidate.Id == id);
                if (note is null)
                {
                    return Results.NotFound();
                }

                var resource = new IdentityResource("note", id.ToString(), note.OrganizationId);
                var allowed = await authorization.AuthorizeAsync(user, resource, new IdentityPermissionRequirement(DemoPermissions.Read));
                return allowed.Succeeded ? Results.Ok(new NoteView(note.Id, note.Title)) : Results.Forbid();
            })
            .RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);

        // Demo only: the e-mails the package asked to send, so the links can be opened without a mail server.
        app.MapGet("/demo/outbox", (DemoOutbox outbox) => outbox.Mails.Reverse());
        app.MapGet("/demo/mode", (Microsoft.Extensions.Options.IOptions<LyraIdentityOptions> options) =>
            new { Mode = options.Value.AuthorizationMode.ToString(), Organizations = options.Value.Organizations.Enabled });
    }
}

/// <summary>A note as the demo API shows it.</summary>
public sealed record NoteView(Guid Id, string Title);
