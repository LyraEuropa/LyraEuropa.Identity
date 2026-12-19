using System.Net;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Outcome of a call to the identity API that answers a value.</summary>
/// <typeparam name="T">Type of the value.</typeparam>
/// <param name="Status">HTTP status of the answer.</param>
/// <param name="ErrorCode">Value of the problem details <c>code</c>, or <c>http_NNN</c> when the server gave none; null on success.</param>
/// <param name="Value">The value, null on failure.</param>
public sealed record IdentityCallResult<T>(HttpStatusCode Status, string? ErrorCode, T? Value) : IdentityCallResult(Status, ErrorCode);
