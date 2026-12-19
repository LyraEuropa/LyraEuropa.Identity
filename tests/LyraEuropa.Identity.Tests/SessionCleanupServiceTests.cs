using System.Threading.Channels;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Tests;

/// <summary>The background cleanup runs on the fake clock's ticks, deletes ended sessions and survives a failing run.</summary>
public sealed class SessionCleanupServiceTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromDays(8);

    [Fact]
    public async Task Each_tick_of_the_interval_deletes_the_ended_sessions_and_logs_the_count()
    {
        var logs = new CleanupLogs();
        var clock = new CleanupClock();
        await using var host = await StartAsync(EnabledCleanup(logs, clock));
        var gone = await host.SignInAsync("gone@example.test");
        await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, cookie: gone.Cookie, guard: true);
        Assert.Equal(1, await CountSessionsAsync(host));

        await clock.TimerCreatedAsync();
        host.Time.Advance(Interval);
        var entry = await logs.NextAsync();

        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal("Identity cleanup deleted 2 ended sessions and tokens.", entry.Message);
        Assert.Equal(0, await CountSessionsAsync(host));
    }

    [Fact]
    public async Task A_failing_run_is_logged_and_the_next_tick_runs_again_while_the_host_keeps_serving()
    {
        var logs = new CleanupLogs();
        var clock = new CleanupClock();
        await using var host = await StartAsync(EnabledCleanup(logs, clock));
        await host.WithDbAsync(db =>
        {
            // The table the cleanup reads first disappears, the way a database that is briefly unavailable fails a query.
            var dropRefreshTokens = "DROP TABLE \"" + db.Model.FindEntityType(typeof(LyraRefreshToken))!.GetTableName() + "\"";
            return db.Database.ExecuteSqlRawAsync(dropRefreshTokens, TestContext.Current.CancellationToken);
        });

        await clock.TimerCreatedAsync();
        host.Time.Advance(Interval);
        var first = await logs.NextAsync();
        host.Time.Advance(Interval);
        var second = await logs.NextAsync();

        foreach (var entry in new[] { first, second })
        {
            Assert.Equal(LogLevel.Error, entry.Level);
            Assert.Equal("Identity cleanup failed; it runs again at the next interval.", entry.Message);
            Assert.IsType<SqliteException>(entry.Exception);
        }

        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync(IdentityRoutes.Features)).StatusCode);
    }

    [Fact]
    public async Task A_host_that_disposes_the_service_without_stopping_it_ends_the_loop_without_a_failure()
    {
        // A host whose start fails (an address already in use) disposes its services without calling StopAsync: the stopping
        // token is cancelled while the loop waits for its next tick, and a failed service would add a failure to the real cause.
        var logs = new CleanupLogs();
        var clock = new CleanupClock();
        var options = new LyraIdentityOptions();
        options.Sessions.CleanupEnabled = true;
        options.Sessions.CleanupInterval = Interval;
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var loggers = new LoggerFactory([logs]);
        var service = new SessionCleanupService(
            provider.GetRequiredService<IServiceScopeFactory>(), Options.Create(options), clock.Wrap(new FakeTimeProvider()), new Logger<SessionCleanupService>(loggers));

        await service.StartAsync(TestContext.Current.CancellationToken);
        await clock.TimerCreatedAsync();
        service.Dispose();
        await service.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        var entry = await logs.NextAsync();

        Assert.Equal(TaskStatus.RanToCompletion, service.ExecuteTask.Status);
        Assert.Equal(LogLevel.Debug, entry.Level);
        Assert.Equal("Identity cleanup stopped with the host.", entry.Message);
    }

    private static HostSettings EnabledCleanup(CleanupLogs logs, CleanupClock clock) => new()
    {
        Services = services =>
        {
            services.AddSingleton<ILoggerProvider>(logs);
            clock.Register(services);
        },
        Identity = options =>
        {
            options.Sessions.CleanupEnabled = true;
            options.Sessions.CleanupInterval = Interval;
        },
    };

    private static Task<int> CountSessionsAsync(IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraSession>().CountAsync(TestContext.Current.CancellationToken));

    /// <summary>Hands over the entries of the cleanup service one at a time, so a test waits for a run instead of sleeping.</summary>
    private sealed class CleanupLogs : ILoggerProvider
    {
        private readonly Channel<CapturedLog> entries = Channel.CreateUnbounded<CapturedLog>();

        public async Task<CapturedLog> NextAsync() =>
            await entries.Reader.ReadAsync(TestContext.Current.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        public ILogger CreateLogger(string categoryName) => new Logger(categoryName == typeof(SessionCleanupService).FullName ? entries.Writer : null);

        public void Dispose() => entries.Writer.TryComplete();

        private sealed class Logger(ChannelWriter<CapturedLog>? writer) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => writer is not null;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                writer?.TryWrite(new CapturedLog(string.Empty, logLevel, formatter(state, exception), exception));
        }
    }

    /// <summary>
    /// Wraps the host clock to report when the cleanup creates its periodic timer: the background service starts on its own thread, so a
    /// tick advanced before the timer exists would be lost and the wait for its run would time out.
    /// </summary>
    private sealed class CleanupClock
    {
        private readonly TaskCompletionSource created = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task TimerCreatedAsync() => created.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        public TimeProvider Wrap(TimeProvider inner) => new SignalingTimeProvider(inner, created);

        public void Register(IServiceCollection services)
        {
            var inner = (TimeProvider)services.Last(descriptor => descriptor.ServiceType == typeof(TimeProvider)).ImplementationInstance!;
            services.AddSingleton(Wrap(inner));
        }

        private sealed class SignalingTimeProvider(TimeProvider inner, TaskCompletionSource created) : TimeProvider
        {
            public override TimeZoneInfo LocalTimeZone => inner.LocalTimeZone;

            public override long TimestampFrequency => inner.TimestampFrequency;

            public override DateTimeOffset GetUtcNow() => inner.GetUtcNow();

            public override long GetTimestamp() => inner.GetTimestamp();

            public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
            {
                var timer = inner.CreateTimer(callback, state, dueTime, period);
                if (period == Interval)
                {
                    created.TrySetResult();
                }

                return timer;
            }
        }
    }
}
