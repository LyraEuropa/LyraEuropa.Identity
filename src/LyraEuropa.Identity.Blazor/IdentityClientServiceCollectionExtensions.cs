using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Registration of the identity client.</summary>
public static class IdentityClientServiceCollectionExtensions
{
    /// <summary>
    /// Registers the session, the authentication state, the API client and the two identity HTTP clients.
    /// Blazor WebAssembly only: the session is a singleton, one per browser tab.
    /// </summary>
    /// <param name="services">The services.</param>
    /// <param name="configure">Sets <see cref="LyraIdentityClientOptions.ApiBaseAddress"/> and the other settings.</param>
    /// <exception cref="PlatformNotSupportedException">Called outside a browser, where the singleton session would be shared by every user.</exception>
    public static IServiceCollection AddLyraIdentityClient(this IServiceCollection services, Action<LyraIdentityClientOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        IdentityClientPlatform.EnsureBrowser(IdentityClientPlatform.IsBrowser());
        services.AddOptions<LyraIdentityClientOptions>()
            .Configure(configure)
            .Validate(options => options.ApiBaseAddress is not null, "LyraIdentityClientOptions.ApiBaseAddress is required.");
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IdentitySession>();
        services.TryAddSingleton<CurrentOrganization>();
        services.TryAddScoped<IdentityApiClient>();
        services.TryAddScoped<IdentityAdminClient>();
        services.TryAddScoped<IdentityOrganizationClient>();
        services.TryAddScoped<IdentityImpersonationClient>();
        services.TryAddScoped<AuthenticationStateProvider, IdentityAuthenticationStateProvider>();
        services.AddAuthorizationCore(authorization => authorization.AddPolicy(
            IdentityClientPolicies.Administrator,
            policy => policy.RequireClaim(IdentityClientPolicies.ClaimType, IdentityClientPolicies.AdministratorClaimValue)));
        services.AddCascadingAuthenticationState();
        services.AddTransient<BrowserCredentialsHandler>();
        services.AddTransient<IdentityBearerHandler>();
        services.AddHttpClient(IdentityHttpClients.Session).AddHttpMessageHandler<BrowserCredentialsHandler>();
        services.AddHttpClient(IdentityHttpClients.Authorized)
            .AddHttpMessageHandler<IdentityBearerHandler>()
            .AddHttpMessageHandler<BrowserCredentialsHandler>();
        return services;
    }

    /// <summary>Adds the access token and the current organization to the requests of one of the application's own HTTP clients.</summary>
    /// <param name="builder">The HTTP client of the application.</param>
    public static IHttpClientBuilder AddLyraIdentityBearer(this IHttpClientBuilder builder) =>
        builder.AddHttpMessageHandler<IdentityBearerHandler>();
}
