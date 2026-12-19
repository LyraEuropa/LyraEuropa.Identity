namespace LyraEuropa.Identity.Internal;

/// <summary>Either a value or an <see cref="IdentityError"/>.</summary>
/// <typeparam name="T">Value type.</typeparam>
internal readonly record struct Outcome<T>(T? Value, IdentityError? Error)
{
    public static implicit operator Outcome<T>(T value) => new(value, null);

    public static implicit operator Outcome<T>(IdentityError error) => new(default, error);
}
