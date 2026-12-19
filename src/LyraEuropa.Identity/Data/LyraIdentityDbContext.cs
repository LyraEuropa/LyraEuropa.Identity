using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Data;

/// <summary>Ready-made context holding only the identity tables, for applications that keep identity in its own database or context.</summary>
/// <param name="options">Context options (provider and connection).</param>
/// <param name="identityOptions">Identity options; <see cref="LyraIdentityOptions.TablePrefix"/> names the tables.</param>
public class LyraIdentityDbContext(DbContextOptions<LyraIdentityDbContext> options, IOptions<LyraIdentityOptions> identityOptions)
    : DbContext(options)
{
    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyLyraIdentityModel(identityOptions.Value.TablePrefix);
    }
}
