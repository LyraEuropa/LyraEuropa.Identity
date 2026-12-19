namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>A signed-in test user: access token and refresh cookie value.</summary>
public sealed record TestSession(Guid UserId, string Email, string AccessToken, string Cookie);
