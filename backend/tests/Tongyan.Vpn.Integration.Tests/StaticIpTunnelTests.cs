using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task StaticIpIsReservedForItsMemberAcrossConcurrentDevicesAndPoolChanges()
    {
        var (store, member, input) = CreateMultiLoginAccount();
        var group = store.ValidateVpnAccess(member.Id, "office")!.Group;
        var other = store.SaveUser(null, input with { Username = "visitor" }, "operator");
        store.SaveStaticIp(new(member.Id, group.Id, "10.50.0.2"), "operator");
        long id = 0;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref id),
            (s, p, u) => store.StartTunnel(s, p, u), store.EndTunnel, () => throw new IOException());
        TunnelConnection Start(string userId) => Assert.IsType<TunnelConnection>(
            registry.Start(store.ValidateVpnAccess(userId, group.Name)!, "198.51.100.8", out _));

        var guest = Start(other.Id);
        Assert.Equal("10.50.0.3", guest.Info.Address);
        var devices = await Task.WhenAll(Task.Run(() => Start(member.Id)), Task.Run(() => Start(member.Id)));
        Assert.Equal(new[] { "10.50.0.2", "10.50.0.4" }, devices.Select(c => c.Info.Address).Order());
        var single = store.SaveUser(member.Id, input with { AllowMultiLogin = false, Revision = member.Revision, Password = null }, "operator");
        Assert.Null(registry.Start(store.ValidateVpnAccess(member.Id, group.Name)!, "198.51.100.9", out var denied));
        Assert.Equal(TunnelAdmission.AccountAlreadyConnected, denied);
        store.SaveUser(member.Id, input with { AllowMultiLogin = true, Revision = single.Revision, Password = null }, "operator");

        store.SaveGroup(group.Id, new(group.Name, "10.52.0.128/25", group.Dns, group.ExcludedRoutes,
            group.AllowedNetworks, group.SessionTimeoutMinutes, group.FullTunnel, group.Mtu, group.Enabled, group.Revision), "operator");
        var migrated = Start(member.Id);
        Assert.Equal("10.52.0.130", migrated.Info.Address);
        Assert.Contains(registry.Active(), c => c.UserId == member.Id && c.Address == "10.50.0.2");
        foreach (var connection in devices.Append(guest).Append(migrated)) await registry.FinishAsync(connection);
        var reconnect = Start(member.Id);
        Assert.Equal(migrated.Info.Address, reconnect.Info.Address);
        await registry.FinishAsync(reconnect);
        Assert.Equal(5, store.ListHistory().Total);
        Assert.Contains(store.ListHistory().Items, h => h.UserId == member.Id && h.Address == "10.50.0.2" && h.EndedAt.HasValue);
    }

    [Theory]
    [InlineData(true, "10.50.0.5")]
    [InlineData(false, "10.50.0.3")]
    public async Task StaticIpChangedBetweenConnectAndLeaseCommitIsRevalidated(bool bindCaller, string expected)
    {
        var (store, member, input) = CreateMultiLoginAccount();
        var group = store.ValidateVpnAccess(member.Id, "office")!.Group;
        var other = store.SaveUser(null, input with { Username = "visitor" }, "operator");
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (session, policy, user) =>
        {
            // 第一次选择动态地址后，管理员占用该地址或为当前账号指定新的固定地址。
            if (id == 1) store.SaveStaticIp(new(bindCaller ? member.Id : other.Id, group.Id,
                bindCaller ? expected : "10.50.0.2"), "operator");
            store.StartTunnel(session, policy, user);
        }, store.EndTunnel, () => throw new IOException());
        using var tun = new MemoryDevice();
        var endpoint = new VpnEndpoint(store.GetSettings()!, store.GetVpnGroups, store.AuthenticateVpn, store.ValidateVpnAccess, tun, registry);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        string ticket = await LoginTicket(endpoint, member.Username, group.Name, stop.Token, input.Password!);
        using var request = new MemoryStream([.. ConnectRequest(ticket), .. CstpCodec.Encode(CstpFrameType.Disconnect, [])]);
        using var response = new MemoryStream();
        await endpoint.ServeAuthenticatedAsync(request, response, "198.51.100.8", stop.Token);
        response.Position = 0;
        var (headers, _) = await ReadHttpAsync(response, stop.Token);
        Assert.Equal("HTTP/1.1 200 CONNECTED", headers[0]);
        Assert.Contains("X-CSTP-Address: " + expected, headers);
        Assert.Equal(2, id);
        Assert.Equal(expected, Assert.Single(store.ListHistory().Items).Address);
        Assert.Empty(registry.Active());
    }
}
