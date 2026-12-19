using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>The identity tables of the context the application registered.</summary>
/// <param name="context">Context mapping the identity model.</param>
internal sealed class IdentityDb(DbContext context)
{
    public DbSet<LyraUser> Users => context.Set<LyraUser>();

    public DbSet<LyraSession> Sessions => context.Set<LyraSession>();

    public DbSet<LyraRefreshToken> RefreshTokens => context.Set<LyraRefreshToken>();

    public DbSet<LyraUserToken> UserTokens => context.Set<LyraUserToken>();

    public DbSet<LyraRecoveryCode> RecoveryCodes => context.Set<LyraRecoveryCode>();

    public DbSet<LyraRole> Roles => context.Set<LyraRole>();

    public DbSet<LyraRolePermission> RolePermissions => context.Set<LyraRolePermission>();

    public DbSet<LyraUserRole> UserRoles => context.Set<LyraUserRole>();

    public DbSet<LyraOrganization> Organizations => context.Set<LyraOrganization>();

    public DbSet<LyraOrganizationMember> Members => context.Set<LyraOrganizationMember>();

    public DbSet<LyraResourceGrant> ResourceGrants => context.Set<LyraResourceGrant>();

    public DbSet<LyraImpersonation> Impersonations => context.Set<LyraImpersonation>();

    public Task<int> SaveChangesAsync(CancellationToken cancellationToken) => context.SaveChangesAsync(cancellationToken);

    public void Detach(object entity) => context.Entry(entity).State = EntityState.Detached;

    /// <summary>
    /// Runs the work in a transaction whose first statement writes the organization row, so the works of one organization run one after
    /// the other on every relational provider: the row lock is held until the commit, and the statements of the next work, run once it
    /// gets the lock, see what the previous one committed. A check followed by a change (keeping at least one owner) is then decided on
    /// the committed rows, which a plain conditional statement does not guarantee under read committed or snapshot isolation (two
    /// statements deleting different rows each see the row the other deletes). Inside a transaction already open on the context, the
    /// work joins it. The work decides before it writes: the transaction is committed whatever it returns, and rolled back if it throws.
    /// </summary>
    public Task<T> SerializedForOrganizationAsync<T>(Guid organizationId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockOrganizationAsync(organizationId, token), work, cancellationToken);

    /// <summary>
    /// Runs the work like <see cref="SerializedForOrganizationAsync"/>, under the lock of the session row: two impersonations started at the
    /// same moment from one session run one after the other, so the second sees the first and replaces it.
    /// </summary>
    public Task<T> SerializedForSessionAsync<T>(Guid sessionId, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken) =>
        SerializedAsync(token => LockSessionAsync(sessionId, token), work, cancellationToken);

    private async Task<T> SerializedAsync<T>(Func<CancellationToken, Task<int>> lockRow, Func<CancellationToken, Task<T>> work, CancellationToken cancellationToken)
    {
        if (context.Database.CurrentTransaction is not null)
        {
            await lockRow(cancellationToken).ConfigureAwait(false);
            return await work(cancellationToken).ConfigureAwait(false);
        }

        // A retrying execution strategy refuses a transaction opened outside of it, so the transaction runs as one retriable unit.
        return await context.Database.CreateExecutionStrategy().ExecuteAsync(
            async attemptToken =>
            {
                var transaction = await context.Database.BeginTransactionAsync(attemptToken).ConfigureAwait(false);
                await using (transaction.ConfigureAwait(false))
                {
                    await lockRow(attemptToken).ConfigureAwait(false);
                    var result = await work(attemptToken).ConfigureAwait(false);
                    await transaction.CommitAsync(attemptToken).ConfigureAwait(false);
                    return result;
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    // Rewrites a column with its own value: no data changes, but the row is locked for writing until the transaction ends.
    private Task<int> LockOrganizationAsync(Guid organizationId, CancellationToken cancellationToken) =>
        Organizations.Where(organization => organization.Id == organizationId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(organization => organization.Name, organization => organization.Name), cancellationToken);

    private Task<int> LockSessionAsync(Guid sessionId, CancellationToken cancellationToken) =>
        Sessions.Where(session => session.Id == sessionId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(session => session.UserId, session => session.UserId), cancellationToken);
}
