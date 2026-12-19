namespace LyraEuropa.Identity.Internal;

/// <summary>A refused operation: HTTP status, stable code and a human title.</summary>
internal sealed record IdentityError(int Status, string Code, string Title);
