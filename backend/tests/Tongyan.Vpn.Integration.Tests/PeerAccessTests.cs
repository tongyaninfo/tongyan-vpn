using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Text;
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
    public async Task SavedGroupAndAccountFlagsRefreshBothDirectionsForEachSelectedGroup()
    {
        var (store, member, input) = CreateMultiLoginAccount();
        var colleague = store.SaveUser(null, input with { Username = "colleague" }, "operator");
        var office = store.ListGroups().Items.Single(g => g.Name == "office");
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        using var tun = new MemoryDevice();
        TunnelConnection Start(UserInfo user, string selectedGroup) => Assert.IsType<TunnelConnection>(
            registry.Start(store.ValidateVpnAccess(user.Id, selectedGroup)!, "source", out _));
        var first = Start(member, "office");
        var second = Start(colleague, "office");
        var third = Start(colleague, "field");
        try
        {
            Pair(first, second, true);
            Pair(first, third, true);
            SetGroup(false);
            Pair(first, second, false);
            Pair(first, third, true);
            SetGroup(true);
            SetUser(true, false);
            Pair(first, second, true);
            Pair(first, third, false);
            SetUser(false, true);
            Pair(first, second, false);
            Pair(first, third, true);
            SetUser(false, false);
            Pair(first, second, false);
            Pair(first, third, false);
            Assert.Equal(3, registry.Active().Length);
        }
        finally { await Task.WhenAll(registry.FinishAsync(first), registry.FinishAsync(second), registry.FinishAsync(third)); }

        void SetGroup(bool allow)
        {
            office = store.SaveGroup(office.Id, new GroupRequest(office.Name, office.AddressPool, office.Dns,
                office.ExcludedRoutes, office.AllowedNetworks, office.SessionTimeoutMinutes, office.FullTunnel,
                office.Mtu, true, office.Revision) { AllowIntraGroupAccess = allow }, "operator");
            registry.CheckAuthorization(store.GetActivePeerAccess);
        }
        void SetUser(bool intra, bool cross)
        {
            colleague = store.SaveUser(colleague.Id, input with
            {
                Username = colleague.Username, Password = null, Revision = colleague.Revision,
                AllowIntraGroupAccess = intra, AllowCrossGroupAccess = cross
            }, "operator");
            registry.CheckAuthorization(store.GetActivePeerAccess);
        }
        void Pair(TunnelConnection left, TunnelConnection right, bool allow)
        {
            foreach (var (from, to) in new[] { (left, right), (right, left) })
            {
                var packet = Packet(from.Info.Address, to.Info.Address);
                registry.RouteFromClient(from, packet, tun);
                Assert.Equal(allow, to.TryReadOutbound(out var message));
                if (allow)
                {
                    try { Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, packet), message.Bytes.ToArray()); }
                    finally { to.ReturnOutbound(message); }
                }
                Assert.False(tun.Written.Reader.TryRead(out _));
            }
        }
    }

    [Fact]
    public async Task PeerFramesGoDirectlyToBothTunnelsAndUpdateTrafficAndAccessAudit()
    {
        int id = 0;
        var batches = new List<SessionAuditBatch>();
        var clock = new FakeClock();
        var audit = new SessionResourceAudit(clock, batches.Add, _ => { });
        var traffic = new TrafficMeter(clock, _ => { }, _ => { });
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _, _) => { }, () => { }, audit, traffic: traffic);
        var left = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var right = Assert.IsType<TunnelConnection>(registry.Start(User with { UserId = "22" }, "source", out _));
        using var tun = new MemoryDevice();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var leftInput = new Pipe();
        var leftOutput = new Pipe();
        var rightInput = new Pipe();
        var rightOutput = new Pipe();
        using var leftReceive = leftOutput.Reader.AsStream();
        using var rightReceive = rightOutput.Reader.AsStream();
        var leftRun = Run(leftInput, leftOutput, left);
        var rightRun = Run(rightInput, rightOutput, right);
        try
        {
            // 伪造的上行既不投递也不计量。随后两个方向各送一个包，并读出完整的 CSTP DATA。
            await leftInput.Writer.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, Packet("192.0.2.9", right.Info.Address)), token);
            await Send(left, right, leftInput, rightReceive);
            await Send(right, left, rightInput, leftReceive);
            await leftInput.Writer.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await rightInput.Writer.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await Task.WhenAll(leftRun, rightRun);
            Assert.False(tun.Written.Reader.TryRead(out _));
        }
        finally
        {
            await deadline.CancelAsync();
            try { await Task.WhenAll(leftRun, rightRun); } catch (OperationCanceledException) { }
            await registry.FinishAsync(left);
            await registry.FinishAsync(right);
        }
        clock.Current = clock.Current.AddSeconds(1);
        traffic.Tick();
        var sampled = traffic.Read([left.Info.UserId, right.Info.UserId], null).Users;
        foreach (var (sender, target) in new[] { (left, right), (right, left) })
        {
            Assert.Equal((20L, 20L), (sender.Received, sender.Sent));
            var point = Assert.Single(sampled[sender.Info.UserId]);
            Assert.Equal((20L, 20L), (point.RxBytes, point.TxBytes));
            var slice = Assert.Single(batches.Where(b => b.SessionId == sender.Info.Id).SelectMany(b => b.Resources));
            Assert.Equal((target.Info.Address, 1L, 20L), (slice.TargetIp, slice.Packets, slice.Bytes));
        }

        async Task Run(Pipe input, Pipe output, TunnelConnection connection)
        {
            using var reader = input.Reader.AsStream();
            using var writer = output.Writer.AsStream();
            await CstpTransfer.RunAsync(reader, writer, tun, connection, registry, token);
        }
        async Task Send(TunnelConnection sender, TunnelConnection recipient, Pipe input, Stream receive)
        {
            var frame = CstpCodec.Encode(CstpFrameType.Data, Packet(sender.Info.Address, recipient.Info.Address));
            await input.Writer.WriteAsync(frame, token);
            var result = new byte[frame.Length];
            await receive.ReadExactlyAsync(result, token);
            Assert.Equal(frame, result);
        }
    }

    [Fact]
    public async Task PermissiveResourceAclDoesNotBypassLeaseStateSourceMtuOrPeerDenial()
    {
        int id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 32);
        var user = User with { Group = Group with { AllowedNetworks = ["0.0.0.0/0"] } };
        using var tun = new MemoryDevice();
        var sender = Assert.IsType<TunnelConnection>(registry.Start(user, "source", out _));
        var peer = Assert.IsType<TunnelConnection>(registry.Start(
            user with { Group = user.Group with { Mtu = 576 } }, "source", out _, waitForConnect: true));
        try
        {
            byte[] packet = Packet(sender.Info.Address, peer.Info.Address);
            registry.RouteFromClient(sender, packet, tun);
            Assert.Equal(0, peer.OutboundCount);
            registry.ConfirmConnected(peer);
            var large = new byte[577];
            packet.CopyTo(large, 0);
            BinaryPrimitives.WriteUInt16BigEndian(large.AsSpan(2), 577);
            registry.RouteFromClient(sender, large, tun);
            registry.RouteToClient(packet);
            registry.RouteToClient(Packet("10.50.0.6", peer.Info.Address));
            registry.RouteFromClient(sender, Packet(sender.Info.Address, "10.50.0.6"), tun);
            registry.RouteFromClient(sender, packet[..19], tun);
            Assert.Equal(0, peer.OutboundCount);
            registry.CheckAuthorization(keys => keys.ToDictionary(k => k, _ => sender.PeerAccess with { GroupAllowsIntraGroupAccess = false }));
            registry.RouteFromClient(sender, packet, tun);
            Assert.Equal(0, peer.OutboundCount);
            Assert.Equal(0, sender.Received);
            Assert.False(tun.Written.Reader.TryRead(out _));
            // 网关保留给普通内网策略；其他非 VPN 资源继续按正常 TUN 上下行处理。
            var gateway = Packet(sender.Info.Address, "10.50.0.1");
            registry.RouteFromClient(sender, gateway, tun);
            Assert.Equal(gateway, await tun.Written.Reader.ReadAsync());
            registry.RouteToClient(Packet("198.51.100.9", sender.Info.Address));
            Assert.True(sender.TryReadOutbound(out var inbound));
            try
            {
                var expected = Packet("198.51.100.9", sender.Info.Address);
                Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, expected), inbound.Bytes.ToArray());
            }
            finally { sender.ReturnOutbound(inbound); }

            registry.CheckAuthorization(keys => keys.ToDictionary(k => k, _ => sender.PeerAccess with { GroupAllowsIntraGroupAccess = true }));
            for (int i = 0; i < 33; i++) registry.RouteFromClient(sender, packet, tun);
            Assert.Equal(32, peer.OutboundCount);
            Assert.Equal(33 * 20L, sender.Received);
            Assert.False(tun.Written.Reader.TryRead(out _));
            Assert.NotNull(registry.Disconnect(peer.Info.Id, "peer-test"));
            registry.RouteFromClient(sender, packet, tun);
            Assert.Equal(33 * 20L, sender.Received);
            Assert.False(tun.Written.Reader.TryRead(out _));
        }
        finally { await registry.FinishAsync(sender); await registry.FinishAsync(peer); }
    }

    [Theory]
    [InlineData(true, true, true, false, true, true)]
    [InlineData(false, true, true, false, false, true)]
    [InlineData(true, false, true, false, false, true)]
    [InlineData(true, true, false, false, true, false)]
    [InlineData(true, true, true, true, false, false)]
    public async Task SplitRoutesAdvertiseEligiblePoolsAndPreserveExplicitExclusions(
        bool groupAllows, bool intra, bool cross, bool full, bool expectOwn, bool expectOther)
    {
        var group = Group with { FullTunnel = full, AllowIntraGroupAccess = groupAllows,
            AllowedNetworks = ["10.9.0.0/16", "10.60.0.0/16"], ExcludedRoutes = ["10.51.0.5/32", "10.52.0.0/16"] };
        var user = User with { Group = group, AllowIntraGroupAccess = intra, AllowCrossGroupAccess = cross,
            OtherGroupAddressPools = ["10.51.0.0/24", "10.52.0.0/24", "10.60.0.0/24"] };
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(user, "source", out _));
        try
        {
            var headers = Encoding.ASCII.GetString(VpnEndpoint.ConnectHeaders(session)).Split("\r\n");
            Assert.Equal(expectOwn, headers.Contains("X-CSTP-Split-Include: 10.50.0.0/255.255.255.248"));
            Assert.Equal(expectOther, headers.Contains("X-CSTP-Split-Include: 10.51.0.0/255.255.255.0"));
            Assert.DoesNotContain("X-CSTP-Split-Include: 10.52.0.0/255.255.255.0", headers);
            Assert.DoesNotContain("X-CSTP-Split-Include: 10.60.0.0/255.255.255.0", headers);
            Assert.Contains("X-CSTP-Split-Exclude: 10.51.0.5/255.255.255.255", headers);
            Assert.Contains("X-CSTP-Split-Exclude: 10.52.0.0/255.255.0.0", headers);
        }
        finally { await registry.FinishAsync(session); }
    }
}
