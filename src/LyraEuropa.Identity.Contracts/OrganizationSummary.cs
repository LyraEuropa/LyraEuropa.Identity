namespace LyraEuropa.Identity.Contracts;

/// <summary>One organization.</summary>
/// <param name="Id">Organization identifier.</param>
/// <param name="Name">Organization name.</param>
/// <param name="Slug">URL-safe organization name.</param>
/// <param name="CreatedAt">Creation date.</param>
public sealed record OrganizationSummary(Guid Id, string Name, string Slug, DateTimeOffset CreatedAt);
