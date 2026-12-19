using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// At startup, creates the organization owner role when organizations are on (and refuses to start when another role already holds
/// its name), and gives the administrator flag to the bootstrap addresses that already have a confirmed account the list never
/// promoted. The schema must exist before the host starts.
/// </summary>
internal sealed class IdentityStartupService(IServiceScopeFactory scopes) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            var services = scope.ServiceProvider;
            var db = services.GetRequiredService<IdentityDb>();
            var options = services.GetRequiredService<IOptions<LyraIdentityOptions>>().Value;
            if (options.Organizations.Enabled)
            {
                await EnsureOwnerRoleAsync(db, options, services.GetRequiredService<TimeProvider>(), cancellationToken).ConfigureAwait(false);
            }

            await PromoteBootstrapAdministratorsAsync(db, services.GetRequiredService<BootstrapAdministrators>(), cancellationToken).ConfigureAwait(false);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    // Saved on its own, so a failure is told apart from the other startup changes.
    private static async Task EnsureOwnerRoleAsync(IdentityDb db, LyraIdentityOptions options, TimeProvider time, CancellationToken cancellationToken)
    {
        var name = options.Organizations.OwnerRoleName;
        if (await OwnerRoleExistsAsync(db, name, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        var role = new LyraRole { Id = Guid.NewGuid(), Name = name, IsOwnerRole = true, CreatedAt = time.GetUtcNow().UtcDateTime };
        var permission = new LyraRolePermission { RoleId = role.Id, Permission = IdentityPermissions.ManageOrganization };
        db.Roles.Add(role);
        db.RolePermissions.Add(permission);
        try
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateException)
        {
            // Another instance starting on the same database at the same moment saved the owner role first: keep it. A role that took
            // the name meanwhile is refused as above, and any other refusal surfaces as it is.
            db.Detach(role);
            db.Detach(permission);
            if (!await OwnerRoleExistsAsync(db, name, cancellationToken).ConfigureAwait(false))
            {
                throw;
            }
        }
    }

    // True when an owner role exists. Role names are unique, so a role that already holds the owner role name without being the owner
    // role stops the startup: making it the owner role would hand the management of every organization to the users who hold it.
    private static async Task<bool> OwnerRoleExistsAsync(IdentityDb db, string name, CancellationToken cancellationToken)
    {
        if (await db.Roles.AnyAsync(role => role.IsOwnerRole, cancellationToken).ConfigureAwait(false))
        {
            return true;
        }

        if (await db.Roles.AnyAsync(role => role.Name == name, cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException(
                $"A role named '{name}' already exists and is not the organization owner role. Rename that role, or choose another owner role name with LyraIdentityOptions.Organizations.OwnerRoleName.");
        }

        return false;
    }

    private static async Task PromoteBootstrapAdministratorsAsync(IdentityDb db, BootstrapAdministrators bootstrap, CancellationToken cancellationToken)
    {
        var emails = bootstrap.NormalizedEmails.ToList();
        if (emails.Count == 0)
        {
            return;
        }

        var users = await db.Users.Where(user => emails.Contains(user.NormalizedEmail) && user.EmailConfirmed && user.BootstrapAppliedAt == null)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var user in users)
        {
            bootstrap.Apply(user);
        }
    }
}
