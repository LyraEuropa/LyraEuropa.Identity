using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>A running impersonation an access token is issued for: its identifier and the real user.</summary>
internal sealed record ImpersonationGrant(Guid Id, LyraUser Actor);
