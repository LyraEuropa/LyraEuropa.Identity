namespace LyraEuropa.Identity.Contracts;

/// <summary>An impersonation that started: the access token now describes the user viewed as, and carries the real actor.</summary>
/// <param name="ImpersonationId">Identifier of the impersonation, as recorded in the audit trail.</param>
/// <param name="AccessToken">Access token of the user viewed as, to send as a bearer token in place of the caller's own.</param>
/// <param name="AccessTokenExpiresAt">Expiry of the access token.</param>
/// <param name="EndsAt">When the impersonation ends on its own, unless it is stopped or the session ends first.</param>
public sealed record ImpersonationResponse(Guid ImpersonationId, string AccessToken, DateTimeOffset AccessTokenExpiresAt, DateTimeOffset EndsAt);
