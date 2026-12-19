using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>The identity client wired as an application wires it, over a fake server and a fake clock.</summary>
internal sealed class ClientHarness : IDisposable
{
    internal static readonly Uri Api = new("https://api.example.test/");

    private readonly ServiceProvider _provider;

    public ClientHarness(FakeIdentityServer server, FakeTimeProvider? clock = null, TimeSpan jitter = default, IReadOnlyList<Uri>? trustedOrigins = null)
    {
        Clock = clock ?? NewClock();
        Server = server;
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddLyraIdentityClient(options =>
        {
            options.ApiBaseAddress = Api;
            options.RenewalJitter = jitter;
            foreach (var origin in trustedOrigins ?? [])
            {
                options.TrustedOrigins.Add(origin);
            }
        });
        services.AddHttpClient(IdentityHttpClients.Session).ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient(IdentityHttpClients.Authorized).ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient("App", client => client.BaseAddress = Api).AddLyraIdentityBearer().ConfigurePrimaryHttpMessageHandler(() => server);
        _provider = services.BuildServiceProvider();
    }

    /// <summary>A harness whose server answers every call with an empty response of the given status.</summary>
    internal static ClientHarness Replying(HttpStatusCode status) =>
        new(new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(status))));

    /// <summary>A harness whose server refuses every call as an expired session, with the given status.</summary>
    internal static ClientHarness RefusingRenewal(HttpStatusCode status) =>
        new(new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Problem(status, IdentityErrorCodes.SessionExpired))));

    public FakeTimeProvider Clock { get; }

    internal static readonly DateTimeOffset Start = new(2026, 1, 1, 8, 0, 0, TimeSpan.Zero);

    internal static FakeTimeProvider NewClock() => new(Start);

    public FakeIdentityServer Server { get; }

    public IServiceProvider Services => _provider;

    public IdentitySession Session => _provider.GetRequiredService<IdentitySession>();

    /// <summary>Opens the session with the given access token, valid for fifteen minutes of the harness clock.</summary>
    public void SignIn(string accessToken) => Session.SignedIn(accessToken, Clock.GetUtcNow().AddMinutes(15));

    /// <summary>An identity API client resolved from a new scope.</summary>
    public IdentityApiClient NewApiClient() => _provider.CreateScope().ServiceProvider.GetRequiredService<IdentityApiClient>();

    /// <summary>Counts the changes the session announces from now on; read the count by calling the returned function.</summary>
    public Func<int> CountChanges()
    {
        var changes = 0;
        Session.Changed += () => changes++;
        return () => changes;
    }

    /// <summary>
    /// The session stays closed for good: no access token, no change announced, nobody authenticated, and asking again does not reach the
    /// server. <paramref name="changes"/> comes from <see cref="CountChanges"/>.
    /// </summary>
    public async Task AssertStaysSignedOutAsync(AuthenticationStateProvider provider, Func<int> changes, int refreshes)
    {
        Assert.False(Session.HasAccessToken);
        Assert.Equal(0, changes());
        Assert.False((await provider.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.Null(await Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Server.AssertRefreshes(refreshes);
    }

    /// <summary>Asking for the token twice gives none, reaches the server once, and leaves no access token.</summary>
    public async Task AssertNoTokenAndOneRenewalAsync()
    {
        Assert.Null(await Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Assert.Null(await Session.GetAccessTokenAsync(TestContext.Current.CancellationToken));
        Server.AssertRefreshes(1);
        Assert.False(Session.HasAccessToken);
    }

    public void Dispose() => _provider.Dispose();
}
