using System.Net;
using System.Net.Sockets;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Internal;

/// <summary>
/// Fixed-window limiter partitioned by endpoint and remote address, applied by an endpoint filter (no middleware to add). An IPv6
/// client is counted by its /64 network, the block one subscriber usually receives, so rotating addresses inside it gains nothing.
/// </summary>
internal sealed class IdentityRateLimiter : IDisposable
{
    private readonly PartitionedRateLimiter<string> limiter;

    public IdentityRateLimiter(IOptions<LyraIdentityOptions> options)
    {
        var settings = options.Value.RateLimiting;
        Enabled = settings.Enabled;
        limiter = PartitionedRateLimiter.Create<string, string>(key => RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = settings.PermitLimit,
            Window = settings.Window,
            QueueLimit = 0,
            AutoReplenishment = true,
        }));
    }

    public bool Enabled { get; }

    public bool TryAcquire(string endpoint, HttpContext context)
    {
        var address = PartitionOf(context.Connection.RemoteIpAddress);
        using var lease = limiter.AttemptAcquire(endpoint + "|" + address);
        return lease.IsAcquired;
    }

    public void Dispose() => limiter.Dispose();

    internal static string PartitionOf(IPAddress? address)
    {
        if (address is null)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4().ToString();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address.ToString();
        }

        var bytes = address.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return new IPAddress(bytes).ToString() + "/64";
    }
}
