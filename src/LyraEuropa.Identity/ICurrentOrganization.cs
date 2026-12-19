namespace LyraEuropa.Identity;

/// <summary>
/// The organization the current request works in, named by the organization header and checked against the signed-in user's memberships
/// (a non-member gets 403 before reaching the endpoint). The application filters its data with <see cref="Id"/>.
/// </summary>
public interface ICurrentOrganization
{
    /// <summary>Organization identifier, null when organizations are disabled, the header is absent or the request is anonymous.</summary>
    Guid? Id { get; }
}
