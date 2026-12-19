namespace LyraEuropa.Identity.Contracts;

/// <summary>Creates an organization; its creator becomes a member with every organization role marked as owner role.</summary>
/// <param name="Name">Organization name.</param>
public sealed record CreateOrganizationRequest(string Name);
