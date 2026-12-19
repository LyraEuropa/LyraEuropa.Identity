using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Data;
using LyraEuropa.Identity.Internal;

namespace LyraEuropa.Identity.DependencyInjection;

/// <summary>Registers the identity server.</summary>
public static class LyraIdentityServiceCollectionExtensions
{
    /// <summary>
    /// Registers the identity server over the application's own context, which must call
    /// <see cref="LyraIdentityModelBuilderExtensions.ApplyLyraIdentityModel"/> and be registered with <c>AddDbContext</c>.
    /// </summary>
    /// <typeparam name="TContext">Context holding the identity tables.</typeparam>
    /// <param name="services">Service collection.</param>
    /// <param name="configure">Sets the options (at least <see cref="IdentityJwtOptions.SigningKey"/>).</param>
    /// <returns>The same service collection.</returns>
    public static IServiceCollection AddLyraIdentity<TContext>(this IServiceCollection services, Action<LyraIdentityOptions> configure)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddOptions<LyraIdentityOptions>().Configure(configure).ValidateOnStart();
        services.AddSingleton<IValidateOptions<LyraIdentityOptions>, LyraIdentityOptionsValidator>();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IIdentityPasswordHasher, IdentityPasswordHasher>();
        services.AddDataProtection();
        services.AddScoped(provider => new IdentityDb(provider.GetRequiredService<TContext>()));
        AddInternals(services);
        AddAuthentication(services);
        return services;
    }

    /// <summary>Registers the identity server with the ready-made <see cref="LyraIdentityDbContext"/>.</summary>
    /// <param name="services">Service collection.</param>
    /// <param name="configureDatabase">Chooses the provider and connection, for example <c>db =&gt; db.UseNpgsql(connectionString)</c>.</param>
    /// <param name="configure">Sets the options (at least <see cref="IdentityJwtOptions.SigningKey"/>).</param>
    /// <returns>The same service collection.</returns>
    public static IServiceCollection AddLyraIdentity(
        this IServiceCollection services, Action<DbContextOptionsBuilder> configureDatabase, Action<LyraIdentityOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configureDatabase);
        services.AddDbContext<LyraIdentityDbContext>(configureDatabase);
        return services.AddLyraIdentity<LyraIdentityDbContext>(configure);
    }

    private static void AddInternals(IServiceCollection services)
    {
        services.AddSingleton<IdentityFeatureState>();
        services.AddSingleton<IdentityEndpointState>();
        services.AddSingleton<IdentityRateLimiter>();
        services.AddSingleton<AccessTokenIssuer>();
        services.AddSingleton<BootstrapAdministrators>();
        services.AddSingleton<SessionCookie>();
        services.AddScoped<SessionService>();
        services.AddScoped<LockoutTracker>();
        services.AddScoped<UserTokenService>();
        services.AddScoped<TwoFactorService>();
        services.AddScoped<LoginService>();
        services.AddScoped<EmailFlowService>();
        services.AddScoped<UserProfiles>();
        services.AddScoped<AccountService>();
        services.AddScoped<AdminUserService>();
        services.AddScoped<RoleService>();
        services.AddScoped<ResourceGrantService>();
        services.AddScoped<OrganizationService>();
        services.AddScoped<OrganizationRights>();
        services.AddScoped<ImpersonationPolicy>();
        services.AddScoped<ImpersonationLog>();
        services.AddScoped<SessionAccessTokens>();
        services.AddScoped<ImpersonationService>();
        services.AddScoped<SessionCleaner>();
        services.AddScoped<CurrentOrganization>();
        services.AddScoped<ICurrentOrganization>(provider => provider.GetRequiredService<CurrentOrganization>());
        services.AddScoped<IIdentityAuthorization, IdentityAuthorizationService>();
        // First, so the no-store mark is armed before the organization check can answer.
        services.AddTransient<IStartupFilter, IdentityNoStoreStartupFilter>();
        services.AddTransient<IStartupFilter, CurrentOrganizationStartupFilter>();
        services.AddHostedService<IdentityStartupService>();
        services.AddHostedService<SessionCleanupService>();
    }

    private static void AddAuthentication(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer(LyraIdentityDefaults.AuthenticationScheme);
        services.Configure<AuthenticationOptions>(options => options.DefaultScheme ??= LyraIdentityDefaults.AuthenticationScheme);
        services.AddSingleton<IConfigureOptions<JwtBearerOptions>, ConfigureIdentityJwtBearer>();
        services.AddAuthorizationBuilder()
            .AddPolicy(LyraIdentityDefaults.SignedInPolicy, policy => policy
                .AddAuthenticationSchemes(LyraIdentityDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser())
            .AddPolicy(LyraIdentityDefaults.AdministratorPolicy, policy => policy
                .AddAuthenticationSchemes(LyraIdentityDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new AdministratorRequirement()));
        services.AddScoped<IAuthorizationHandler, AdministratorAuthorizationHandler>();
        services.AddScoped<IAuthorizationHandler, PermissionAuthorizationHandler>();
        services.AddScoped<IAuthorizationHandler, ResourcePermissionAuthorizationHandler>();
    }
}
