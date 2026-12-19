namespace LyraEuropa.Identity.Internal;

/// <summary>Endpoint metadata of the identity routes: their answers are marked <c>Cache-Control: no-store</c>.</summary>
internal sealed class IdentityNoStoreMetadata
{
    private IdentityNoStoreMetadata()
    {
    }

    public static IdentityNoStoreMetadata Instance { get; } = new();
}
