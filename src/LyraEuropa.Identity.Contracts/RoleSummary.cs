namespace LyraEuropa.Identity.Contracts;

/// <summary>One role and the permissions it grants.</summary>
/// <param name="Id">Role identifier.</param>
/// <param name="Name">Role name.</param>
/// <param name="Permissions">Permission keys granted by the role.</param>
public sealed record RoleSummary(Guid Id, string Name, IReadOnlyList<string> Permissions);
