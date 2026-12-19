namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Application data owned by one organization, to prove the isolation an application gets from the current organization.</summary>
public sealed class TestProject
{
    public string Id { get; set; } = string.Empty;

    public Guid OrganizationId { get; set; }

    public string Name { get; set; } = string.Empty;
}
