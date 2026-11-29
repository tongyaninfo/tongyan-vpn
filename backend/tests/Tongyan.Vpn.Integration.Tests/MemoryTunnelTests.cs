using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Net;
using System.Text;
using System.Threading.Channels;
using System.Xml.Linq;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    private static readonly GroupInfo Group = new("10", "staff", "10.50.0.0/29", ["10.9.0.53"],
        ["10.9.8.0/24"], ["10.9.0.0/16"], 30, false, 1400, true, 1);
    internal static readonly VpnIdentity User = new("21", "tester", Group);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GroupNetworksControlRoutingAndBidirectionalAccess(bool fullTunnel)
    {
        var group = Group with { FullTunnel = fullTunnel,
            ExcludedRoutes = ["192.0.2.128/25"], AllowedNetworks = ["192.0.2.10/32"] };
        var registry = new TunnelRegistry(() => 31, (_, _, _) => { }, (_, _) => { }, () => { });
        var user = User with { Group = group };
        var connection = Assert.IsType<TunnelConnection>(registry.Start(user, "198.51.100.3", out _));
        try
        {
            string headers = Encoding.ASCII.GetString(VpnEndpoint.ConnectHeaders(connection));
            if (fullTunnel) Assert.DoesNotContain("X-CSTP-Split-Include:", headers);
            else Assert.Contains("X-CSTP-Split-Include: 192.0.2.10/255.255.255.255\r\n", headers);
            Assert.Contains("X-CSTP-Split-Exclude: 192.0.2.128/255.255.255.128\r\n", headers);
            Assert.True(connection.Policy.AllowsOutbound(Packet(connection.Info.Address, "192.0.2.10")));
            Assert.False(connection.Policy.AllowsOutbound(Packet(connection.Info.Address, "192.0.2.11")));
            Assert.True(connection.Policy.AllowsInbound(Packet("192.0.2.10", connection.Info.Address)));
            Assert.False(connection.Policy.AllowsInbound(Packet("192.0.2.11", connection.Info.Address)));
        }
        finally { await registry.FinishAsync(connection); }

        Assert.Null(registry.Start(user with { Group = group with { AllowedNetworks = [] } }, "198.51.100.3", out var admission));
        Assert.Equal(TunnelAdmission.PolicyDenied, admission);
    }

    [Fact]
    public async Task AuthConnectBothDirectionsAndAdminDisconnectUseSameSession()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var clientToServer = new Pipe();
        var serverToClient = new Pipe();
        using var send = clientToServer.Writer.AsStream();
        using var receive = new BufferedStream(serverToClient.Reader.AsStream());
        using var tap = new MemoryDevice();
        TunnelSessionInfo? finished = null;
        string? endReason = null;
        var events = new System.Collections.Concurrent.ConcurrentQueue<SyslogActivity>();
        var trafficClock = new FakeClock();
        var traffic = new TrafficMeter(trafficClock, _ => { }, _ => { });
        var registry = new TunnelRegistry(() => 31, (_, _, _) => { }, (snapshot, reason) =>
            (finished, endReason) = (snapshot, reason), () => throw new InvalidOperationException(), traffic: traffic);
        var endpoint = new VpnEndpoint(new("Portal", 443, "test.invalid", "", 1), () => [Group.Name],
            (user, password, group, _) => user == User.Username && password == "synthetic" && group == Group.Name ? User : null,
            (id, group) => id == User.UserId && group == Group.Name ? User : null, tap, registry,
            new DaemonActivities(events.Enqueue, TimeProvider.System));
        var run = endpoint.ServeAuthenticatedAsync(clientToServer.Reader.AsStream(),
            serverToClient.Writer.AsStream(), "192.0.2.9", token);

        await PostAsync(send, "/", "<config-auth type=\"init\"/>", token);
        var (first, challenge) = await ReadHttpAsync(receive, token);
        Assert.Equal("HTTP/1.1 200 OK", first[0]);
        var form = XDocument.Parse(challenge).Descendants("form").Single();
        Assert.Contains("staff", challenge);
        await PostAsync(send, (string)form.Attribute("action")!, """
            <config-auth type="auth-reply"><group-select>staff</group-select><auth><username>tester</username><password>synthetic</password></auth></config-auth>
            """, token);
        var (_, success) = await ReadHttpAsync(receive, token);
        string cookie = XDocument.Parse(success).Descendants("session-token").Single().Value;
        await send.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn={cookie}\r\nX-CSTP-MTU: 1300\r\n\r\n"), token);
        var (connected, _) = await ReadHttpAsync(receive, token);
        Assert.Equal("HTTP/1.1 200 CONNECTED", connected[0]);
        Assert.Contains("X-CSTP-Address: 10.50.0.2", connected);
        Assert.Contains("X-CSTP-MTU: 1300", connected);
        Assert.Contains("X-CSTP-Split-Exclude: 10.9.8.0/255.255.255.0", connected);

        byte[] outbound = Packet("10.50.0.2", "10.9.0.11");
        await send.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, Packet("10.50.0.3", "10.9.0.11")), token);
        await send.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, Packet("10.50.0.2", "192.0.2.3")), token);
        await send.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, outbound), token);
        Assert.Equal(outbound, await tap.Written.Reader.ReadAsync(token));
        byte[] inbound = Packet("10.9.0.11", "10.50.0.2");
        registry.RouteToClient(Packet("192.0.2.3", "10.50.0.2"));
        registry.RouteToClient(inbound);
        byte[] frame = new byte[CstpCodec.HeaderSize + inbound.Length];
        await receive.ReadExactlyAsync(frame, token);
        Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, inbound), frame);

        var ipc = new IpcEndpoint(registry);
        var online = await ipc.ExecuteAsync(new("1", "sessions", "admin"), token);
        var row = Assert.Single(online.Sessions!);
        var result = await ipc.ExecuteAsync(new("2", "disconnect", "admin", row.Id, "test"), token);
        Assert.True(result.Success);
        try { await run; } catch (OperationCanceledException) { }
        Assert.Empty(registry.Active());
        Assert.Equal(outbound.Length, finished!.BytesReceived);
        Assert.Equal(inbound.Length, finished.BytesSent);
        trafficClock.Current = trafficClock.Current.AddSeconds(1);
        traffic.Tick();
        var transferred = Assert.Single(traffic.Read([User.UserId], null).Users[User.UserId]);
        Assert.Equal(outbound.Length, transferred.RxBytes);
        Assert.Equal(inbound.Length, transferred.TxBytes);
        Assert.Equal("admin: test", endReason);
        var established = Assert.Single(events, x => x.EventCode == "session.connected");
        Assert.Equal(("vpn-session", 6, finished.Id), (established.AppName, established.Severity, established.Fields!["sessionId"]));
        Assert.Equal("1300", Assert.Single(events, x => x.EventCode == "protocol.cstp.negotiated").Fields!["mtu"]);
    }

    [Fact]
    public async Task AddressPendingDisconnectAndBoundedQueueRemainConsistent()
    {
        int starts = 0;
        var user = User with { Group = Group with { AddressPool = "10.50.0.0/30" } };
        var pool = new TrackingFramePool();
        var reg = new TunnelRegistry(() => Interlocked.Increment(ref starts), (_, _, _) => { }, (_, _, _) => { },
            () => { }, resourceAudit: null, framePool: pool, sendQueueFrames: 32);
        var a = Assert.IsType<TunnelConnection>(reg.Start(user, "192.0.2.3", out _));
        Assert.Null(reg.Start(user, "192.0.2.4", out var exhausted));
        Assert.Equal(TunnelAdmission.PoolExhausted, exhausted);
        for (int i = 0; i < 48; i++) reg.RouteToClient(Packet("10.9.0.42", a.Info.Address));
        Assert.Equal(32, a.OutboundCount);
        Assert.Equal(32, pool.Outstanding);
        Assert.Equal(32, pool.Rents);
        Assert.Equal(16, a.Dropped);
        var stats = a.Snapshot().SendDiagnostics!;
        Assert.Equal(32, stats.QueueDepth);
        Assert.Equal(32, stats.QueuePeak);
        Assert.Equal(16, stats.QueueFullCount);
        var disconnected = reg.Disconnect(a.Info.Id, "reason");
        Assert.False(disconnected!.IsCompleted);
        Assert.Same(disconnected, reg.Disconnect(a.Info.Id, "again"));
        Assert.Null(reg.Start(user, "192.0.2.4", out _));
        await reg.FinishAsync(a);
        Assert.True(await disconnected);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
        var b = Assert.IsType<TunnelConnection>(reg.Start(user, "192.0.2.3", out _));
        Assert.Equal(a.Info.Address, b.Info.Address);
        await reg.FinishAsync(b);
        Assert.Null(reg.Start(User with { Group = Group with { AllowedNetworks = [] } }, "192.0.2.3", out _));
    }

    [Fact]
    public async Task ConcurrentReservationsAndFailedPersistenceReleaseExactlyOnce()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var user = User with { Group = Group with { AddressPool = "10.50.0.0/30" } };
        int starts = 0, ends = 0;
        var reg = new TunnelRegistry(() => 41, (_, _, _) =>
        {
            if (Interlocked.Increment(ref starts) == 1)
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
                throw new IOException("synthetic");
            }
        }, (_, _) =>
        {
            if (Interlocked.Increment(ref ends) == 1) throw new IOException("retry");
        }, () => { });
        var failed = Task.Run(() => Assert.Throws<IOException>(() => reg.Start(user, "192.0.2.1", out _)));
        try
        {
            Assert.True(entered.Wait(TimeSpan.FromSeconds(5)));
            Assert.Empty(reg.Active());
            Assert.Null(reg.Start(user, "192.0.2.2", out var pending));
            Assert.Equal(TunnelAdmission.PoolExhausted, pending);
        }
        finally { release.Set(); }
        await failed;
        var current = Assert.IsType<TunnelConnection>(reg.Start(user, "192.0.2.2", out _));
        var disconnect = reg.Disconnect(current.Info.Id, "test");
        await Task.WhenAll(reg.FinishAsync(current), reg.FinishAsync(current));
        Assert.True(await disconnect!);
        Assert.Equal(2, ends);
        Assert.Empty(reg.Active());
        Assert.Equal("10.50.0.2", current.Info.Address);
    }

    [Fact]
    public async Task ExhaustedPoolAndFailedReleaseAreReported()
    {
        int fatal = 0;
        var reg = new TunnelRegistry(() => 42, (_, _, _) => { }, (_, _) => throw new IOException("synthetic"),
            () => Interlocked.Increment(ref fatal));
        var user = User with { Group = Group with { AddressPool = "10.50.0.0/30" } };
        var current = Assert.IsType<TunnelConnection>(reg.Start(user, "source", out _));
        Assert.Null(reg.Start(user, "source", out var full));
        Assert.Equal(TunnelAdmission.PoolExhausted, full);
        var pending = reg.Disconnect(current.Info.Id, "test");
        await Assert.ThrowsAsync<IOException>(() => reg.FinishAsync(current));
        Assert.False(await pending!);
        Assert.Equal(1, fatal);
        Assert.Null(reg.Start(user, "source", out var offline));
        Assert.Equal(TunnelAdmission.ServerBusy, offline);
    }

    [Theory]
    [InlineData("removed", "account-access-revoked")]
    [InlineData("password", "account-access-revoked")]
    [InlineData("db", "authorization-store-unavailable")]
    public async Task OnlineAuthorizationRefreshStopsForwardingAndAuditsClosure(string change, string expected)
    {
        string? endReason = null;
        var reg = new TunnelRegistry(() => 64, (_, _, _) => { }, (_, reason) => endReason = reason, () => { });
        var user = User with { UserRevision = 7 };
        var tunnel = Assert.IsType<TunnelConnection>(reg.Start(user, "source", out _));
        var key = (user.UserId, user.Group.Id);
        // 身份版本未变，组网络策略继续沿用初始快照。
        reg.CheckAuthorization(keys =>
        {
            Assert.Equal(key, Assert.Single(keys));
            return new() { [key] = tunnel.PeerAccess };
        });
        Assert.False(tunnel.Stop.IsCancellationRequested);
        reg.CheckAuthorization(_ => change switch
        {
            "removed" => [],
            "password" => new() { [key] = tunnel.PeerAccess with { UserRevision = 8 } },
            _ => throw new IOException("synthetic")
        });
        Assert.True(tunnel.Stop.IsCancellationRequested);
        Assert.Empty(reg.Active());
        reg.RouteToClient(Packet("10.9.0.42", tunnel.Info.Address));
        Assert.Equal(0, tunnel.OutboundCount);
        await reg.FinishAsync(tunnel);
        Assert.Equal(expected, endReason);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InvalidCredentialsOrChangedAccountRevisionCannotEstablishTunnel(bool invalid)
    {
        int starts = 0;
        var reg = new TunnelRegistry(() => 42, (_, _, _) => Interlocked.Increment(ref starts), (_, _) => { }, () => { });
        using var tun = new MemoryDevice();
        var endpoint = new VpnEndpoint(new("Portal", 443, "test.invalid", "", 1), () => [Group.Name],
            (_, _, _, _) => invalid ? null : User, (_, _) => User with { UserRevision = User.UserRevision + 1 }, tun, reg);
        const string auth = "<config-auth type=\"auth-reply\"><auth><username>test</username><password>test</password></auth></config-auth>";
        var login = $"POST /auth HTTP/1.1\r\nConnection: close\r\nContent-Length: {Encoding.ASCII.GetByteCount(auth)}\r\n\r\n{auth}";
        async Task<(List<string>, string)> Exchange(string request)
        {
            using var receive = new MemoryStream(Encoding.ASCII.GetBytes(request));
            using var reply = new MemoryStream();
            await endpoint.ServeAuthenticatedAsync(receive, reply, "source", CancellationToken.None);
            reply.Position = 0;
            return await ReadHttpAsync(reply, CancellationToken.None);
        }
        var (headers, body) = await Exchange(login);
        if (invalid)
        {
            Assert.Equal("HTTP/1.1 401 Unauthorized", headers[0]);
            Assert.Contains("Authentication failed.", body);
            Assert.DoesNotContain("session-token", body);
        }
        else
        {
            string cookie = XDocument.Parse(body).Descendants("session-token").Single().Value;
            var (denied, _) = await Exchange($"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn={cookie}\r\n\r\n");
            Assert.Equal("HTTP/1.1 401 Unauthorized", denied[0]);
        }
        Assert.Equal(0, starts);
    }

    [Fact]
    public void TicketsAreSourceBoundExpiringAndSingleUse()
    {
        var clock = new FakeClock();
        var tickets = new AccessTickets(clock);
        string? one = tickets.Issue(User, "source");
        Assert.Null(tickets.Consume(one, "other"));
        Assert.Equal(User, tickets.Consume(one, "source"));
        Assert.Null(tickets.Consume(one, "source"));
        string? two = tickets.Issue(User, "source");
        clock.Current = clock.Current.AddSeconds(61);
        Assert.Null(tickets.Consume(two, "source"));
    }

    [Theory]
    [InlineData("Content-Length: 1\r\nContent-Length: 1")]
    [InlineData("Transfer-Encoding: chunked")]
    [InlineData("Content-Length: 100000")]
    public async Task RequestReaderRejectsAmbiguousOrOversizeBody(string headers)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes($"POST / HTTP/1.1\r\n{headers}\r\n\r\nx"));
        await Assert.ThrowsAsync<InvalidDataException>(() => TunnelHttpRequest.ReadAsync(stream, default));
    }

    private static async Task PostAsync(Stream writer, string path, string body, CancellationToken token)
    {
        var raw = Encoding.UTF8.GetBytes(body);
        await writer.WriteAsync(Encoding.ASCII.GetBytes($"POST {path} HTTP/1.1\r\nContent-Length: {raw.Length}\r\n\r\n"), token);
        await writer.WriteAsync(raw, token);
    }

    internal static async Task<(List<string>, string)> ReadHttpAsync(Stream reader, CancellationToken token)
    {
        var headers = new List<string>();
        int length = 0;
        while (true)
        {
            string line = Encoding.ASCII.GetString(await BoundedInput.ReadLineAsync(reader, 4096, token, true));
            if (line.Length == 0) break;
            headers.Add(line);
            if (line.StartsWith("Content-Length:", StringComparison.Ordinal))
                length = int.Parse(line["Content-Length:".Length..]);
        }
        byte[] body = new byte[length];
        await reader.ReadExactlyAsync(body, token);
        return (headers, Encoding.UTF8.GetString(body));
    }

    private static byte[] Packet(string src, string dst)
    {
        byte[] ip = new byte[20];
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip.AsSpan(2), 20);
        IPAddress.Parse(src).GetAddressBytes().CopyTo(ip, 12);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(ip, 16);
        return ip;
    }

    private sealed class FakeClock : TimeProvider
    {
        internal DateTimeOffset Current = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Current;
    }

    internal sealed class MemoryDevice : ITunnelDevice
    {
        internal readonly Channel<byte[]> Written = Channel.CreateUnbounded<byte[]>();
        public bool TryWrite(ReadOnlySpan<byte> packet) => Written.Writer.TryWrite(packet.ToArray());
        public int ReadPacket(byte[] buffer) => throw new NotSupportedException();
        public void Dispose() { }
    }
}
