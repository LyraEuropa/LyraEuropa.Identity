using System.Data.Common;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>
/// Runs an action once, just before the first database command that matches, so a concurrent request or a change made by the
/// application lands exactly between two statements of the request under test. The action runs before the command, on the same
/// asynchronous flow, and the command then runs as usual. It can also run an action just before the next transaction starts, which
/// lands between the checks of a request and the writes it saves together.
/// </summary>
public sealed partial class CommandHook : DbCommandInterceptor, IDbTransactionInterceptor
{
    private readonly Lock gate = new();
    private Func<DbCommand, bool>? match;
    private Func<Task>? action;
    private Func<Task>? beforeTransaction;

    /// <summary>How many times an armed action ran.</summary>
    public int Fired { get; private set; }

    /// <summary>Registers the hook on the test context; pass it to <see cref="HostSettings.Services"/>.</summary>
    public Action<IServiceCollection> Register => services => services.ConfigureDbContext<TestDbContext>(options => options.AddInterceptors(this));

    public void Arm(Func<DbCommand, bool> when, Func<Task> run)
    {
        lock (gate)
        {
            match = when;
            action = run;
        }
    }

    /// <summary>Runs the action once, just before the next transaction of the test context begins.</summary>
    public void ArmBeforeTransaction(Func<Task> run)
    {
        lock (gate)
        {
            beforeTransaction = run;
        }
    }

    public async ValueTask<InterceptionResult<DbTransaction>> TransactionStartingAsync(
        DbConnection connection, TransactionStartingEventData eventData, InterceptionResult<DbTransaction> result, CancellationToken cancellationToken = default)
    {
        Func<Task>? run;
        lock (gate)
        {
            run = beforeTransaction;
            beforeTransaction = null;
            if (run is not null)
            {
                Fired++;
            }
        }

        if (run is not null)
        {
            await run();
        }

        return result;
    }

    /// <summary>An UPDATE of the identity table whose SET clause assigns exactly these columns.</summary>
    public static Func<DbCommand, bool> Updates(string table, params string[] columns) => command =>
    {
        var text = command.CommandText;
        if (!text.StartsWith($"UPDATE \"identity_{table}\"", StringComparison.Ordinal))
        {
            return false;
        }

        var set = text[text.IndexOf("SET", StringComparison.Ordinal)..text.IndexOf("WHERE", StringComparison.Ordinal)];
        var assigned = AssignedColumn().Matches(set).Select(found => found.Groups[1].Value).Order(StringComparer.Ordinal);
        return assigned.SequenceEqual(columns.Order(StringComparer.Ordinal), StringComparer.Ordinal);
    };

    /// <summary>A SELECT whose first table is this identity table.</summary>
    public static Func<DbCommand, bool> Selects(string table) => command =>
        command.CommandText.StartsWith("SELECT", StringComparison.Ordinal)
        && command.CommandText.Contains($"FROM \"identity_{table}\"", StringComparison.Ordinal);

    /// <summary>An INSERT into this identity table.</summary>
    public static Func<DbCommand, bool> Inserts(string table) => command =>
        command.CommandText.Contains($"INSERT INTO \"identity_{table}\"", StringComparison.Ordinal);

    public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
    {
        await FireAsync(command);
        return result;
    }

    public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
    {
        await FireAsync(command);
        return result;
    }

    private async Task FireAsync(DbCommand command)
    {
        Func<Task>? run = null;
        lock (gate)
        {
            if (match is not null && match(command))
            {
                run = action;
                match = null;
                action = null;
                Fired++;
            }
        }

        if (run is not null)
        {
            await run();
        }
    }

    [GeneratedRegex("\"(\\w+)\" = ")]
    private static partial Regex AssignedColumn();
}
