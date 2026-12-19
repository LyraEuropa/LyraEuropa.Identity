namespace LyraEuropa.Identity.Tests;

public sealed class RateLimiterPartitionTests
{
    [Fact]
    public void Addresses_of_one_IPv6_64_network_share_one_counter()
    {
        var first = IdentityRateLimiter.PartitionOf(IPAddress.Parse("2001:db8:1:2:aaaa:bbbb:cccc:1"));
        var second = IdentityRateLimiter.PartitionOf(IPAddress.Parse("2001:db8:1:2:1234:5678:9abc:def0"));
        var otherNetwork = IdentityRateLimiter.PartitionOf(IPAddress.Parse("2001:db8:1:3::1"));

        Assert.Equal(first, second);
        Assert.NotEqual(first, otherNetwork);
    }

    [Fact]
    public void IPv4_addresses_are_counted_one_by_one_even_when_mapped_to_IPv6()
    {
        Assert.Equal("192.0.2.10", IdentityRateLimiter.PartitionOf(IPAddress.Parse("::ffff:192.0.2.10")));
        Assert.NotEqual(IdentityRateLimiter.PartitionOf(IPAddress.Parse("192.0.2.10")), IdentityRateLimiter.PartitionOf(IPAddress.Parse("192.0.2.11")));
        Assert.Equal("unknown", IdentityRateLimiter.PartitionOf(null));
    }
}
