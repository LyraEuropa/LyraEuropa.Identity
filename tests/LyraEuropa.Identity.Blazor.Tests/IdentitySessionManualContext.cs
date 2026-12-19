namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>
/// Holds the work posted to it until the test runs it, so a test decides exactly when a renewal resumes after its
/// <c>Task.Yield</c>. Work runs with no synchronization context, so later awaits never come back to this one.
/// </summary>
internal sealed class IdentitySessionManualContext : SynchronizationContext
{
    private readonly Queue<(SendOrPostCallback Callback, object? State)> _posted = new();

    public int Pending
    {
        get
        {
            lock (_posted)
            {
                return _posted.Count;
            }
        }
    }

    public override void Post(SendOrPostCallback d, object? state)
    {
        lock (_posted)
        {
            _posted.Enqueue((d, state));
        }
    }

    public override void Send(SendOrPostCallback d, object? state) => d(state);

    /// <summary>Runs <paramref name="action"/> with this context current: what it posts waits for <see cref="RunPending"/>.</summary>
    public T Capture<T>(Func<T> action)
    {
        var previous = Current;
        SetSynchronizationContext(this);
        try
        {
            return action();
        }
        finally
        {
            SetSynchronizationContext(previous);
        }
    }

    /// <summary>Runs <paramref name="action"/> with this context current.</summary>
    public void Capture(Action action) => Capture(() =>
    {
        action();
        return 0;
    });

    /// <summary>Runs every posted callback on the calling thread, including those posted meanwhile.</summary>
    public void RunPending()
    {
        var previous = Current;
        SetSynchronizationContext(null);
        try
        {
            while (TryTake(out var work))
            {
                work.Callback(work.State);
            }
        }
        finally
        {
            SetSynchronizationContext(previous);
        }
    }

    private bool TryTake(out (SendOrPostCallback Callback, object? State) work)
    {
        lock (_posted)
        {
            return _posted.TryDequeue(out work);
        }
    }
}
