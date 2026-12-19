namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>The creation date, the plain user and the role the administration page tests share.</summary>
internal static class AdminFixtures
{
    internal static readonly DateTimeOffset Created = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    internal static readonly UserSummary Bob =
        new(Guid.NewGuid(), "bob@example.test", "Bob", EmailConfirmed: true, IsDisabled: false, IsAdministrator: false, TwoFactorEnabled: false, Created, null);

    internal static readonly RoleSummary Reader = new(Guid.NewGuid(), "Reader", ["notes.read"]);
}
