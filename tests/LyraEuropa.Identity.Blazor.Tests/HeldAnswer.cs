using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>
/// A client harness whose fake server holds its first answer until the test releases it, so the test acts while the call is on the wire:
/// it waits for <see cref="ReceivedAsync"/>, does what it wants, then calls <see cref="Release"/>.
/// </summary>
internal sealed class HeldAnswer : IDisposable
{
    private readonly TaskCompletionSource _received = new();
    private readonly TaskCompletionSource _release = new();

    private HeldAnswer(Func<FakeTimeProvider, HttpResponseMessage> answer)
    {
        var clock = ClientHarness.NewClock();
        Server = new FakeIdentityServer(async (_, _) =>
        {
            _received.TrySetResult();
            await _release.Task;
            return answer(clock);
        });
        Harness = new ClientHarness(Server, clock);
    }

    internal FakeIdentityServer Server { get; }

    internal ClientHarness Harness { get; }

    /// <summary>A renewal the server answers, once released, with this access token valid for fifteen minutes.</summary>
    internal static HeldAnswer Renewal(string accessToken) =>
        new(clock => FakeIdentityServer.Json(new AccessTokenResponse(accessToken, clock.GetUtcNow().AddMinutes(15))));

    /// <summary>A renewal the server refuses, once released, as an expired session.</summary>
    internal static HeldAnswer RefusedRenewal() =>
        new(_ => FakeIdentityServer.Problem(HttpStatusCode.Unauthorized, IdentityErrorCodes.SessionExpired));

    /// <summary>Completes once the server holds the request.</summary>
    internal Task ReceivedAsync() => _received.Task.WaitAsync(TestContext.Current.CancellationToken);

    internal void Release() => _release.SetResult();

    public void Dispose() => Harness.Dispose();
}
