namespace LyraEuropa.Identity.Contracts;

/// <summary>Asks to view the application as another user, from the caller's own session.</summary>
/// <param name="UserId">The user to view the application as.</param>
/// <param name="OrganizationId">
/// The organization the caller manages and the user belongs to. Required from an organization manager; optional from an
/// administrator of the whole application, who may name one so the audit trail records it.
/// </param>
/// <param name="Reason">Why the caller views the application as this user; required, at most <see cref="MaximumReasonLength"/> characters.</param>
public sealed record StartImpersonationRequest(Guid UserId, Guid? OrganizationId, string Reason)
{
    /// <summary>Largest accepted <see cref="Reason"/>, in characters.</summary>
    public const int MaximumReasonLength = 500;
}
