namespace LyraEuropa.Identity.Blazor;

/// <summary>
/// Organization the user works in; sent with every authorized call so the server scopes the data to it. The selection is
/// cleared when the session ends, so the next user of the same tab does not inherit it.
/// </summary>
public sealed class CurrentOrganization : IDisposable
{
    private readonly IdentitySession _session;

    /// <summary>Creates the selection, bound to the session it belongs to.</summary>
    /// <param name="session">The session; when it ends, the selection is cleared.</param>
    public CurrentOrganization(IdentitySession session)
    {
        _session = session;
        _session.Changed += ClearWhenSignedOut;
    }

    /// <summary>Selected organization, or null.</summary>
    public Guid? Id { get; private set; }

    /// <summary>Raised when the selection changes.</summary>
    public event Action? Changed;

    /// <summary>Selects an organization, or none.</summary>
    /// <param name="organizationId">Organization identifier, or null.</param>
    public void Select(Guid? organizationId)
    {
        if (Id == organizationId)
        {
            return;
        }

        Id = organizationId;
        Changed?.Invoke();
    }

    /// <inheritdoc />
    public void Dispose() => _session.Changed -= ClearWhenSignedOut;

    private void ClearWhenSignedOut()
    {
        if (!_session.HasAccessToken)
        {
            Select(null);
        }
    }
}
