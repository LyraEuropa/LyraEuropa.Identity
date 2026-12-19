using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace LyraEuropa.Identity.Data;

/// <summary>Adds the identity tables to an application's own <see cref="DbContext"/>.</summary>
public static class LyraIdentityModelBuilderExtensions
{
    /// <summary>Default prefix of the identity table names.</summary>
    public const string DefaultTablePrefix = LyraIdentityOptions.DefaultTablePrefix;

    private static readonly ValueConverter<DateTime, DateTime> UtcConverter =
        new(value => value, value => DateTime.SpecifyKind(value, DateTimeKind.Utc));

    private static readonly ValueConverter<DateTime?, DateTime?> NullableUtcConverter =
        new(value => value, value => value.HasValue ? DateTime.SpecifyKind(value.Value, DateTimeKind.Utc) : null);

    /// <summary>
    /// Maps the identity entities. Call it from <c>OnModelCreating</c> of the context passed to <c>AddLyraIdentity&lt;TContext&gt;</c>.
    /// The mapping uses no provider-specific feature; the application creates the schema (migrations or <c>EnsureCreated</c>).
    /// </summary>
    /// <param name="modelBuilder">Model builder of the context.</param>
    /// <param name="tablePrefix">Prefix of every identity table name.</param>
    /// <returns>The same model builder.</returns>
    public static ModelBuilder ApplyLyraIdentityModel(this ModelBuilder modelBuilder, string tablePrefix = DefaultTablePrefix)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        ArgumentNullException.ThrowIfNull(tablePrefix);
        MapUsers(modelBuilder.Entity<LyraUser>(), tablePrefix);
        MapSessions(modelBuilder, tablePrefix);
        MapUserTokens(modelBuilder, tablePrefix);
        MapRoles(modelBuilder, tablePrefix);
        MapOrganizations(modelBuilder, tablePrefix);
        MapResourceGrants(modelBuilder.Entity<LyraResourceGrant>(), tablePrefix);
        MapImpersonations(modelBuilder.Entity<LyraImpersonation>(), tablePrefix);
        ApplyUtcConverters(modelBuilder);
        return modelBuilder;
    }

    private static void MapUsers(EntityTypeBuilder<LyraUser> user, string prefix)
    {
        user.ToTable(prefix + "users");
        user.HasKey(x => x.Id);
        user.Property(x => x.Email).HasMaxLength(256).IsRequired();
        user.Property(x => x.NormalizedEmail).HasMaxLength(256).IsRequired();
        user.HasIndex(x => x.NormalizedEmail).IsUnique();
        user.Property(x => x.DisplayName).HasMaxLength(100).IsRequired();
        user.Property(x => x.PasswordHash).HasMaxLength(512);
        user.Property(x => x.TwoFactorSecret).HasMaxLength(1024);
        user.Property(x => x.RecoveryCodeKey).HasMaxLength(1024);
    }

    private static void MapSessions(ModelBuilder modelBuilder, string prefix)
    {
        var session = modelBuilder.Entity<LyraSession>();
        session.ToTable(prefix + "sessions");
        session.HasKey(x => x.Id);
        session.HasOne<LyraUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);

        var token = modelBuilder.Entity<LyraRefreshToken>();
        token.ToTable(prefix + "refresh_tokens");
        token.HasKey(x => x.Id);
        token.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        token.HasIndex(x => x.TokenHash).IsUnique();
        token.HasIndex(x => x.ExpiresAt);
        token.HasOne<LyraSession>().WithMany().HasForeignKey(x => x.SessionId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapUserTokens(ModelBuilder modelBuilder, string prefix)
    {
        var token = modelBuilder.Entity<LyraUserToken>();
        token.ToTable(prefix + "user_tokens");
        token.HasKey(x => x.Id);
        token.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        token.HasIndex(x => x.TokenHash).IsUnique();
        token.HasOne<LyraUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);

        var code = modelBuilder.Entity<LyraRecoveryCode>();
        code.ToTable(prefix + "recovery_codes");
        code.HasKey(x => x.Id);
        code.Property(x => x.CodeHash).HasMaxLength(64).IsRequired();
        code.HasIndex(x => new { x.UserId, x.CodeHash });
        code.HasOne<LyraUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapRoles(ModelBuilder modelBuilder, string prefix)
    {
        var role = modelBuilder.Entity<LyraRole>();
        role.ToTable(prefix + "roles");
        role.HasKey(x => x.Id);
        role.Property(x => x.Name).HasMaxLength(100).IsRequired();
        role.HasIndex(x => x.Name).IsUnique();

        var permission = modelBuilder.Entity<LyraRolePermission>();
        permission.ToTable(prefix + "role_permissions");
        permission.HasKey(x => new { x.RoleId, x.Permission });
        permission.Property(x => x.Permission).HasMaxLength(200);
        permission.HasOne<LyraRole>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);

        var userRole = modelBuilder.Entity<LyraUserRole>();
        userRole.ToTable(prefix + "user_roles");
        userRole.HasKey(x => x.Id);
        userRole.HasIndex(x => new { x.UserId, x.RoleId, x.OrganizationId });
        userRole.HasOne<LyraUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        userRole.HasOne<LyraRole>().WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        userRole.HasOne<LyraOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapOrganizations(ModelBuilder modelBuilder, string prefix)
    {
        var organization = modelBuilder.Entity<LyraOrganization>();
        organization.ToTable(prefix + "organizations");
        organization.HasKey(x => x.Id);
        organization.Property(x => x.Name).HasMaxLength(100).IsRequired();
        organization.Property(x => x.Slug).HasMaxLength(120).IsRequired();
        organization.HasIndex(x => x.Slug).IsUnique();

        var member = modelBuilder.Entity<LyraOrganizationMember>();
        member.ToTable(prefix + "organization_members");
        member.HasKey(x => new { x.OrganizationId, x.UserId });
        member.HasIndex(x => x.UserId);
        member.HasOne<LyraOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
        member.HasOne<LyraUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }

    private static void MapResourceGrants(EntityTypeBuilder<LyraResourceGrant> grant, string prefix)
    {
        grant.ToTable(prefix + "resource_grants");
        grant.HasKey(x => x.Id);
        grant.Property(x => x.ResourceType).HasMaxLength(100).IsRequired();
        grant.Property(x => x.ResourceId).HasMaxLength(200).IsRequired();
        grant.Property(x => x.Permission).HasMaxLength(200).IsRequired();
        grant.HasIndex(x => new { x.UserId, x.OrganizationId, x.ResourceType, x.ResourceId, x.Permission }).IsUnique();
        grant.HasOne<LyraUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        grant.HasOne<LyraOrganization>().WithMany().HasForeignKey(x => x.OrganizationId).OnDelete(DeleteBehavior.Cascade);
    }

    // No foreign key: the audit trail outlives the session, the actor and the target.
    private static void MapImpersonations(EntityTypeBuilder<LyraImpersonation> impersonation, string prefix)
    {
        impersonation.ToTable(prefix + "impersonations");
        impersonation.HasKey(x => x.Id);
        impersonation.Property(x => x.ActorEmail).HasMaxLength(256).IsRequired();
        impersonation.Property(x => x.TargetEmail).HasMaxLength(256).IsRequired();
        impersonation.Property(x => x.Reason).HasMaxLength(500).IsRequired();
        impersonation.Property(x => x.IpAddress).HasMaxLength(64);
        impersonation.Property(x => x.EndReason).HasMaxLength(32);
        impersonation.HasIndex(x => x.SessionId);
        impersonation.HasIndex(x => new { x.OrganizationId, x.StartedAt });
        impersonation.HasIndex(x => x.StartedAt);
    }

    // Dates are written in UTC; reading them back marks them UTC so every provider round-trips the same value.
    private static void ApplyUtcConverters(ModelBuilder modelBuilder)
    {
        Type[] identityTypes =
        [
            typeof(LyraUser), typeof(LyraSession), typeof(LyraRefreshToken), typeof(LyraUserToken), typeof(LyraRecoveryCode), typeof(LyraRole),
            typeof(LyraOrganization), typeof(LyraOrganizationMember), typeof(LyraResourceGrant), typeof(LyraImpersonation),
        ];
        foreach (var type in identityTypes)
        {
            var entity = modelBuilder.Entity(type);
            foreach (var property in type.GetProperties())
            {
                if (property.PropertyType == typeof(DateTime))
                {
                    entity.Property(property.Name).HasConversion(UtcConverter);
                }
                else if (property.PropertyType == typeof(DateTime?))
                {
                    entity.Property(property.Name).HasConversion(NullableUtcConverter);
                }
            }
        }
    }
}
