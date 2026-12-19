using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Keeps the text of every database command the test context runs, so a test can count the statements of one request.</summary>
public sealed class CommandCounter : DbCommandInterceptor
{
    private readonly ConcurrentQueue<string> commands = new();

    /// <summary>Registers the counter on the test context; pass it to <see cref="HostSettings.Services"/>.</summary>
    public Action<IServiceCollection> Register => services => services.ConfigureDbContext<TestDbContext>(options => options.AddInterceptors(this));

    /// <summary>Every command counted since the last reset.</summary>
    public IReadOnlyList<string> Commands => [.. commands];

    /// <summary>Forgets the commands counted so far.</summary>
    public void Reset() => commands.Clear();

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
    {
        commands.Enqueue(command.CommandText);
        return ValueTask.FromResult(result);
    }

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
    {
        commands.Enqueue(command.CommandText);
        return ValueTask.FromResult(result);
    }
}
