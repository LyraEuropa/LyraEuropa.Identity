using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>
/// Holds the access token in memory only and renews it from the session cookie. One renewal runs at a time:
/// concurrent callers share it. The token is renewed before its expiry, so long-lived connections never wait on it.
/// </summary>
/// <remarks>Registered as a singleton: meant for Blazor WebAssembly, where the application runs for one user.</remarks>
public sealed class IdentitySession : IDisposable
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly LyraIdentityClientOptions _options;
    private readonly TimeProvider _timeProvider;
    private static readonly TimeSpan RenewalRetryDelay = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MaxRenewalDelay = TimeSpan.FromDays(1);
    private readonly Lock _gate = new();
    private Task<bool>? _renewal;
    private ITimer? _renewalTimer;
    private string? _accessToken;
    private DateTimeOffset _expiresAt;
    private bool _signedOut;
    private bool _disposed;

    // Incremented each time the held token is stored or forgotten. A renewal reads it when it starts and changes nothing
    // when it answers after a sign-in or a sign-out it did not see: it can neither sign the user back in nor end a newer session.
    private int _generation;

    /// <summary>Creates the session.</summary>
    /// <param name="httpClientFactory">Factory of the <see cref="IdentityHttpClients.Session"/> client.</param>
    /// <param name="options">Client settings.</param>
    /// <param name="timeProvider">Clock.</param>
    public IdentitySession(IHttpClientFactory httpClientFactory, IOptions<LyraIdentityClientOptions> options, TimeProvider timeProvider)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _timeProvider = timeProvider;
    }

    /// <summary>Raised when the user signs in, signs out, the session ends on the server, or a renewal changes the user's claims.</summary>
    public event Action? Changed;

    /// <summary>True while an access token is held.</summary>
    public bool HasAccessToken
    {
        get
        {
            lock (_gate)
            {
                return _accessToken is not null;
            }
        }
    }

    /// <summary>
    /// Returns a usable access token, renewing it first when it is missing or about to expire. Null when there is no session.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait, not a shared renewal.</param>
    public async Task<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        string? current;
        bool signedOut;
        lock (_gate)
        {
            current = IsFresh() ? _accessToken : null;
            signedOut = _signedOut;
        }

        if (current is not null || signedOut)
        {
            return current;
        }

        await RenewAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            return _accessToken is not null && _timeProvider.GetUtcNow() < _expiresAt ? _accessToken : null;
        }
    }

    /// <summary>Renews the access token from the session cookie. Concurrent calls share one request.</summary>
    /// <returns>True when a new token was obtained.</returns>
    public Task<bool> RenewAsync()
    {
        lock (_gate)
        {
            // The generation is read here, under the lock, before the renewal yields: a sign-out that lands before the
            // renewal resumes is seen when it answers.
            return _renewal ??= RunRenewalAsync(_generation);
        }
    }

    /// <summary>Stores the access token answered by a sign-in.</summary>
    /// <param name="accessToken">The token.</param>
    /// <param name="expiresAt">Its expiry.</param>
    public void SignedIn(string accessToken, DateTimeOffset expiresAt)
    {
        Store(accessToken, expiresAt);
        Changed?.Invoke();
    }

    /// <summary>Forgets the access token, after a sign-out or a refused renewal.</summary>
    public void SignedOut()
    {
        lock (_gate)
        {
            _accessToken = null;
            _signedOut = true;
            _generation++;
            StopRenewalTimer();
        }

        Changed?.Invoke();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_gate)
        {
            // A renewal still in flight may answer later: it schedules nothing once the session is disposed.
            _disposed = true;
            StopRenewalTimer();
        }
    }

    private bool IsFresh() => _accessToken is not null && _timeProvider.GetUtcNow() < _expiresAt - _options.RenewBeforeExpiry;

    private async Task<bool> RunRenewalAsync(int generation)
    {
        // Never complete synchronously: the shared task must be stored before it clears itself.
        await Task.Yield();
        try
        {
            return await RequestRenewalAsync(generation).ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                _renewal = null;
            }
        }
    }

    private async Task<bool> RequestRenewalAsync(int generation)
    {
        var client = _httpClientFactory.CreateClient(IdentityHttpClients.Session);
        using var request = new HttpRequestMessage(HttpMethod.Post, _options.RouteUri(IdentityRoutes.Refresh));
        request.Headers.Add(IdentityRoutes.SessionGuardHeader, "1");
        using var response = await client.SendAsync(request).ConfigureAwait(false);
        // 204: the browser holds no session cookie (an anonymous visitor). A server before 1.1 answers 401 instead.
        if (response.StatusCode is HttpStatusCode.NoContent or HttpStatusCode.Unauthorized or HttpStatusCode.BadRequest or HttpStatusCode.Forbidden)
        {
            bool hadSession;
            lock (_gate)
            {
                if (_generation != generation)
                {
                    // Signed in or out while this renewal was in flight: that newer state stands.
                    return false;
                }

                hadSession = _accessToken is not null;
                _accessToken = null;
                _signedOut = true;
                _generation++;
                // No token is held any more: the renewal scheduled for the ended one must not call the server.
                StopRenewalTimer();
            }

            if (hadSession)
            {
                Changed?.Invoke();
            }

            return false;
        }

        response.EnsureSuccessStatusCode();
        var token = await response.Content.ReadFromJsonAsync<AccessTokenResponse>().ConfigureAwait(false)
            ?? throw new InvalidOperationException("The renewal answered no access token.");
        string? previous;
        lock (_gate)
        {
            if (_generation != generation)
            {
                // Signed in or out while this renewal was in flight: its token is dropped.
                return false;
            }

            previous = _accessToken;
            Store(token.AccessToken, token.ExpiresAt);
        }

        // The server recomputes the name and the administrator flag in every token: a change is shown at once.
        if (previous is null || !AccessTokenClaims.DescribeTheSameUser(previous, token.AccessToken))
        {
            Changed?.Invoke();
        }

        return true;
    }

    private async Task RenewInBackgroundAsync()
    {
        try
        {
            await RenewAsync().ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            // Server unreachable: the current token stays usable until its expiry, so try again shortly.
            lock (_gate)
            {
                RetryRenewalLater();
            }
        }
    }

    private void RetryRenewalLater()
    {
        if (_disposed || _accessToken is null || _timeProvider.GetUtcNow() >= _expiresAt)
        {
            return;
        }

        StartRenewalTimer(RenewalRetryDelay);
    }

    private void Store(string accessToken, DateTimeOffset expiresAt)
    {
        lock (_gate)
        {
            _accessToken = accessToken;
            _expiresAt = expiresAt;
            _signedOut = false;
            _generation++;
            ScheduleRenewal();
        }
    }

    private void ScheduleRenewal()
    {
        if (_disposed)
        {
            return;
        }

        var jitter = _options.RenewalJitter > TimeSpan.Zero ? _options.RenewalJitter * Random.Shared.NextDouble() : TimeSpan.Zero;
        var due = _expiresAt - _options.RenewBeforeExpiry - jitter - _timeProvider.GetUtcNow();
        due = due < TimeSpan.Zero ? TimeSpan.Zero : due;
        // Timers refuse very long delays; a token that lives longer is simply renewed earlier than needed.
        due = due > MaxRenewalDelay ? MaxRenewalDelay : due;

        StartRenewalTimer(due);
    }

    private void StartRenewalTimer(TimeSpan due)
    {
        StopRenewalTimer();
        _renewalTimer = _timeProvider.CreateTimer(_ => _ = RenewInBackgroundAsync(), null, due, Timeout.InfiniteTimeSpan);
    }

    private void StopRenewalTimer()
    {
        _renewalTimer?.Dispose();
        _renewalTimer = null;
    }
}
