using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>
/// A fake clock that tells the test each time the code under test creates a timer. The session creates its renewal timer
/// when it stores a token and its retry timer when a background renewal fails, so a test waits for that moment instead of polling.
/// </summary>
internal sealed class TimerSignalClock() : FakeTimeProvider(ClientHarness.Start)
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    private readonly Lock _gate = new();
    private readonly List<(int Count, TaskCompletionSource Signal)> _waiters = [];
    private int _created;

    public int TimersCreated
    {
        get
        {
            lock (_gate)
            {
                return _created;
            }
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = base.CreateTimer(callback, state, dueTime, period);
        lock (_gate)
        {
            _created++;
            foreach (var waiter in _waiters.Where(waiter => waiter.Count <= _created).ToList())
            {
                _waiters.Remove(waiter);
                waiter.Signal.SetResult();
            }
        }

        return timer;
    }

    /// <summary>Completes once <paramref name="count"/> timers have been created since the clock started.</summary>
    public Task TimerCreatedAsync(int count)
    {
        lock (_gate)
        {
            if (_created >= count)
            {
                return Task.CompletedTask;
            }

            // Continuations run elsewhere: the code under test creates its timers while it holds its own lock.
            var signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add((count, signal));
            // The patience only ends a test whose timer never comes; a passing test never waits for it.
            return signal.Task.WaitAsync(Patience, TestContext.Current.CancellationToken);
        }
    }
}
