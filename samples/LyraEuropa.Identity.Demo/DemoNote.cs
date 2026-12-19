namespace LyraEuropa.Identity.Demo;

/// <summary>Data of the demo application, separated by organization when organizations are on.</summary>
public sealed class DemoNote
{
    public Guid Id { get; set; }

    public Guid? OrganizationId { get; set; }

    public Guid AuthorId { get; set; }

    public string Title { get; set; } = string.Empty;
}
