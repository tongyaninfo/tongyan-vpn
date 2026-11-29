using Tongyan.Vpn.Shared.Common;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class VpnClientEndpointTests
{
    [Theory]
    [InlineData(" VPN.Example.Test.:0443 ", "vpn.example.test", 443, "vpn.example.test:443")]
    [InlineData("vpn.example.test", "vpn.example.test", null, "vpn.example.test")]
    [InlineData("例子.example:10443", "xn--fsqu00a.example", 10443, "xn--fsqu00a.example:10443")]
    [InlineData("192.0.2.45:65535", "192.0.2.45", 65535, "192.0.2.45:65535")]
    [InlineData("[2001:0DB8::12]:10443", "2001:db8::12", 10443, "[2001:db8::12]:10443")]
    [InlineData("2001:DB8::12:443", "2001:db8::12:443", null, "2001:db8::12:443")]
    public void NormalizesHostAndKeepsAnExplicitPort(string input, string host, int? port, string stored)
    {
        Assert.True(VpnClientEndpoint.TryParse(input, out var endpoint));
        Assert.Equal(host, endpoint.Host);
        Assert.Equal(port, endpoint.Port);
        Assert.True(VpnClientEndpoint.TryNormalize(input, out var normalized));
        Assert.Equal(stored, normalized);
    }

    [Theory]
    [InlineData("https://vpn.example.test:10443")]
    [InlineData("vpn.example.test:10443/path")]
    [InlineData("vpn.example.test:10443?query")]
    [InlineData("vpn.example.test:10443#fragment")]
    [InlineData("admin@vpn.example.test:10443")]
    [InlineData("vpn.example.test: 10443")]
    [InlineData("*.example.test:10443")]
    [InlineData("vpn.example.test:")]
    [InlineData("vpn.example.test:+443")]
    [InlineData("vpn.example.test:0")]
    [InlineData("vpn.example.test:65536")]
    [InlineData("vpn.example.test:000001")]
    [InlineData("127.1:10443")]
    [InlineData("192.0.02.1:10443")]
    [InlineData("[192.0.2.1]:10443")]
    [InlineData("[2001:db8::12]")]
    [InlineData("[fe80::1%eth0]:10443")]
    public void RejectsInvalidPublicAuthorities(string input)
    {
        Assert.False(VpnClientEndpoint.TryParse(input, out _));
        Assert.False(VpnClientEndpoint.TryNormalize(input, out _));
    }

    [Fact]
    public void EmptyInputClearsTheOverride()
    {
        Assert.False(VpnClientEndpoint.TryParse("  ", out _));
        Assert.True(VpnClientEndpoint.TryNormalize("  ", out var normalized));
        Assert.Equal("", normalized);
    }
}
