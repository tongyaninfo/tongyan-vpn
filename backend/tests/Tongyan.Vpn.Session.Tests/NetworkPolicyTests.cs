using System.Net;
using Tongyan.Vpn.Session;
using Xunit;

namespace Tongyan.Vpn.Session.Tests;

public sealed class NetworkPolicyTests
{
    [Fact]
    public void PoolSkipsGatewayReusesReleasedLeaseAndReportsExhaustion()
    {
        Assert.True(Ipv4Pool.TryParse("192.0.2.252/30", out var pool));
        Assert.Equal("255.255.255.252", pool.Netmask);
        Assert.True(pool.TryAllocate([], out var first));
        Assert.Equal("192.0.2.254", first);
        Assert.False(pool.TryAllocate([first], out _));
        Assert.True(pool.TryAllocate([], out var reused));
        Assert.Equal(first, reused);
    }

    [Theory]
    [InlineData("192.0.2.5/24")]
    [InlineData("192.0.2.1/32")]
    [InlineData("::/64")]
    [InlineData("127.1/8")]
    [InlineData("192.0.2.0/-1")]
    [InlineData("192.0.2.0/99")]
    public void InvalidPoolIsRejected(string input) => Assert.False(Ipv4Pool.TryParse(input, out _));

    public static byte[] Packet(string source, string destination)
    {
        var bytes = new byte[20];
        bytes[0] = 0x45;
        bytes[3] = 20;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(bytes, 12);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(bytes, 16);
        return bytes;
    }

    [Fact]
    public void EnforcesLeaseAndRemoteNetworkInBothDirections()
    {
        const string assigned = "192.0.2.2", remote = "198.51.100.20";
        Assert.True(Ipv4Policy.TryCreate(assigned, ["198.51.100.0/24"], out var policy));
        Assert.True(policy.AllowsOutbound(Packet(assigned, remote)));
        Assert.True(policy.AllowsInbound(Packet(remote, assigned)));
        Assert.False(policy.AllowsOutbound(Packet("192.0.2.3", remote)));
        Assert.False(policy.AllowsOutbound(Packet(assigned, "203.0.113.1")));
        Assert.False(policy.AllowsInbound(Packet("203.0.113.1", assigned)));
        Assert.False(policy.AllowsInbound(Packet(remote, "192.0.2.3")));
        Assert.True(Ipv4Policy.TryCreate(assigned, [], out var deny));
        Assert.False(deny.AllowsOutbound(Packet(assigned, remote)));
    }

    [Theory]
    [InlineData(0, 0x46)]
    [InlineData(0, 0x60)]
    [InlineData(3, 19)]
    [InlineData(3, 21)]
    public void RejectsOptionsWrongFamilyAndMalformedLengths(int index, byte value)
    {
        var packet = Packet("192.0.2.2", "198.51.100.20");
        packet[index] = value;
        Assert.False(Ipv4Policy.TryGetDestination(packet, out _));
    }
}

public sealed class LifetimeTests
{
    [Fact]
    public void RepeatedDisconnectWaitsForFinalRelease()
    {
        var life = new TunnelLifetime();
        Assert.False(life.Complete());
        Assert.True(life.MarkOnline());
        Assert.False(life.MarkOnline());
        Assert.True(life.BeginDisconnect());
        Assert.True(life.BeginDisconnect());
        Assert.Equal(TunnelState.Disconnecting, life.State);
        Assert.False(life.MarkOnline());
        Assert.True(life.Complete());
        Assert.False(life.BeginDisconnect());
        Assert.False(life.MarkOnline());
    }

    [Fact]
    public void SetupFailureCanReleaseBeforeEverGoingOnline()
    {
        var life = new TunnelLifetime();
        Assert.True(life.BeginDisconnect());
        Assert.True(life.Complete());
        Assert.Equal(TunnelState.Closed, life.State);
    }
}
