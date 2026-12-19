using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Internal;

/// <summary>Runs <see cref="SessionCleaner"/> periodically.</summary>
internal sealed class SessionCleanupService(
    IServiceScopeFactory scopes, IOptions<LyraIdentityOptions> options, TimeProvider time, ILogger<SessionCleanupService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var sessions = options.Value.Sessions;
        if (!sessions.CleanupEnabled)
        {
            return;
        }

        using var timer = new PeriodicTimer(sessions.CleanupInterval, time);
        while (await NextTickAsync(timer, stoppingToken).ConfigureAwait(false))
        {
            await RunOnceAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    private async Task<bool> NextTickAsync(PeriodicTimer timer, CancellationToken stoppingToken)
    {
        try
        {
            return await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The host is stopping, or disposes the service after a failed start without calling StopAsync: the loop ends
            // here as it should, instead of failing the service and adding a failure and a critical entry to the real cause.
            logger.LogDebug("Identity cleanup stopped with the host.");
            return false;
        }
    }

    private async Task RunOnceAsync(CancellationToken stoppingToken)
    {
        try
        {
            var scope = scopes.CreateAsyncScope();
            await using (scope.ConfigureAwait(false))
            {
                var deleted = await scope.ServiceProvider.GetRequiredService<SessionCleaner>().CleanAsync(stoppingToken).ConfigureAwait(false);
                logger.LogInformation("Identity cleanup deleted {Count} ended sessions and tokens.", deleted);
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // A failed run (database briefly unavailable) is logged and retried at the next tick instead of stopping the host.
            logger.LogError(exception, "Identity cleanup failed; it runs again at the next interval.");
        }
    }
}
