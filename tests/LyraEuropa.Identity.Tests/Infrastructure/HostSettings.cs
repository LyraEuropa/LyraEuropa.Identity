using Microsoft.AspNetCore.Builder;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>What a test changes in the test host.</summary>
public sealed class HostSettings
{
    public Action<LyraIdentityOptions>? Identity { get; init; }

    public bool WithEmailSender { get; init; }

    /// <summary>
    /// Gives every database context its own connection to a shared in-memory database, so parallel requests really run side by side
    /// (one shared connection cannot be used by two requests at once).
    /// </summary>
    public bool ConnectionPerContext { get; init; }

    /// <summary>Runs before <c>AddLyraIdentity</c>, so a registration here wins over the package default.</summary>
    public Action<IServiceCollection>? Services { get; init; }

    /// <summary>Runs on the created schema, before the host starts.</summary>
    public Func<TestDbContext, Task>? Seed { get; init; }

    public Action<WebApplication>? Map { get; init; }
}
