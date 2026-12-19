using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Internal;

/// <summary>Where the identity endpoints are mapped, so the session cookie is scoped to the session routes.</summary>
internal sealed class IdentityEndpointState
{
    public string Prefix { get; set; } = IdentityRoutes.DefaultPrefix;

    /// <summary>True once the identity endpoints are mapped: only then is an unrouted answer below <see cref="Prefix"/> an identity answer.</summary>
    public bool Mapped { get; set; }

    public string SessionPath => Prefix.TrimEnd('/') + "/" + IdentityRoutes.Session;
}
