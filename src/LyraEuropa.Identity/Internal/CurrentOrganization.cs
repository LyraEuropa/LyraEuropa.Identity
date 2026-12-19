namespace LyraEuropa.Identity.Internal;

/// <summary>Per-request holder of the checked organization, set by <see cref="CurrentOrganizationMiddleware"/>.</summary>
internal sealed class CurrentOrganization : ICurrentOrganization
{
    public Guid? Id { get; set; }
}
