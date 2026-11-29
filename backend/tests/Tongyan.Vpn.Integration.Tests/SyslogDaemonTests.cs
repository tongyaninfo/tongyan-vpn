using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net.Sockets;
using System.Text;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public void LocalCountersAcceptMixedAuditAndFailureActivitiesInTheSameBatch()
    {
        SyslogActivity[] batch = [
            new("vpn-storage", "retention.pruned", 6, new Dictionary<string,string> { ["count"] = "12" }),
            new("vpn-pool", "lease.released", 6),
            new("vpn-tun", "tun.packet.dropped", 4, new Dictionary<string,string> { ["count"] = "2", ["reasonCode"] = "acl" })
        ];
        using var local = new StringWriter();
        DaemonHost.WriteLocalDiagnostics(batch, local);
        Assert.Equal("vpn-tun tun.packet.dropped: acl count=2." + local.NewLine, local.ToString());
    }

    [Fact]
    public async Task PortRebindSessionDropsAndAuthorizationFailureUseBackgroundLocalDiagnostics()
    {
        var pending = new List<SyslogActivity>();
        var events = new DaemonActivities(pending.Add, TimeProvider.System);
        // 套接字仅模拟监听器占位，不绑定、不监听，也不连接任何目标。
        using var listener = new VpnListener(41000, () => new("Test", 41001, "vpn.invalid", "", 1),
            port => port == 41000 ? new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
                : throw new SocketException((int)SocketError.AddressAlreadyInUse), events);
        Assert.Equal("LISTENER_PORT_IN_USE", listener.Apply(1, default).Code);
        var reg = new TunnelRegistry(() => 8, (_, _, _) => { }, (_, _) => { }, () => { }, events);
        var session = Assert.IsType<TunnelConnection>(reg.Start(User, "192.0.2.7", out _));
        session.Drop("acl");
        reg.CheckAuthorization(_ => throw new IOException("synthetic"));
        await reg.FinishAsync(session);
        // 本机诊断消费独立于 Syslog 是否开启；本地补充记录不会重复投影到远端。
        using var local = new StringWriter();
        DaemonHost.WriteLocalDiagnostics(pending, local);
        Assert.Contains("VPN TCP port 41001: AddressAlreadyInUse.", local.ToString());
        Assert.Contains("VPN authorization unavailable.", local.ToString());
        Assert.Contains("Tunnel 8: dropped 1 packets.", local.ToString());
        Assert.Equal(["tun.packet.dropped", "storage.auth.failed"], pending.Where(DaemonHost.ShouldForward).Select(x => x.EventCode));
    }

    private sealed class ActivityClock : TimeProvider
    {
        private long seconds;
        public override long GetTimestamp() => seconds;
        public override long TimestampFrequency => 1;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddSeconds(seconds);
        public void AdvanceMinute() => seconds += 60;
    }

    [Fact]
    public async Task UnmappedTunPacketsAndInvalidIpcCommandsUseBoundedReasons()
    {
        var clock = new ActivityClock();
        List<SyslogActivity> sent = [];
        var events = new DaemonActivities(sent.Add, clock);
        var registry = new TunnelRegistry(() => 9, (_, _, _) => { }, (_, _) => { }, () => { }, events);
        var ipc = new IpcEndpoint(registry, activities: events);
        using var meter = new MeterListener();
        Dictionary<string, long> counters = [];
        meter.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == "Tongyan.Vpn.Daemon.Tun" && instrument.Name == "vpn.tun.unmapped_packets")
                listener.EnableMeasurementEvents(instrument);
        };
        meter.SetMeasurementEventCallback<long>((_, value, tags, _) => counters[(string)tags[0].Value!] = value);
        meter.Start();
        for (int i = 0; i < 3; i++)
        {
            registry.RouteToClient([]);
            registry.RouteToClient(Packet("10.9.0.3", "10.50.0.9"));
            var invalid = await ipc.ExecuteAsync(new("1", "UNTRUSTED_PRIVATE_NAME"), default);
            Assert.Equal("INVALID_REQUEST", invalid.Code);
        }
        Assert.Equal("OK", (await ipc.ExecuteAsync(new("2", "sessions"), default)).Code);
        clock.AdvanceMinute();
        events.Flush();
        meter.RecordObservableInstruments();
        Assert.True(counters["invalid-ipv4"] >= 3);
        Assert.True(counters["no-active-lease"] >= 3);
        Assert.Equal(4, sent.Count);
        foreach (var (app, reason) in new[] { ("vpn-ipc", "unknown-command"), ("vpn-tun", "invalid-ipv4") })
        {
            var observed = sent.Where(e => e.AppName == app).ToArray();
            Assert.Equal(["1", "2"], observed.Select(e => e.Fields!["count"]));
            Assert.All(observed, e => Assert.Equal((4, reason), (e.Severity, e.Fields!["reasonCode"])));
        }
    }

    [Fact]
    public async Task SessionAuditSeparatesWriteRetriesUnconfirmedBatchesAndKnownLostRows()
    {
        List<SyslogActivity> sent = [];
        var events = new DaemonActivities(sent.Add, TimeProvider.System);
        bool broken = true;
        var audit = new SessionResourceAudit(TimeProvider.System, _ =>
        {
            if (broken) throw new IOException("synthetic");
        }, events.SessionAudit);
        var session = audit.Start("11");
        session.Record(Packet("10.50.0.2", "10.9.0.3"));
        await audit.CheckpointAsync(default);
        session.Record(Packet("10.50.0.2", "10.9.0.4"));
        Assert.False(await audit.FinishAsync(session));
        broken = false;
        var next = audit.Start("12");
        next.Record(Packet("10.50.0.2", "10.9.0.5"));
        Assert.True(await audit.FinishAsync(next));
        Assert.Equal([("write-failed", 4), ("final-write-unconfirmed", 3), ("buffer-discarded", 3), ("write-recovered", 5)],
            sent.Select(e => (e.Fields!["reasonCode"], e.Severity)));
    }

    [Fact]
    public async Task HealthyRefreshDpdAndKeepaliveProduceNoSyslog()
    {
        var clock = new ActivityClock();
        List<SyslogActivity> sent = [];
        var events = new DaemonActivities(sent.Add, clock);
        var reg = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, events);
        var session = Assert.IsType<TunnelConnection>(reg.Start(User, "192.0.2.5", out _));
        using var input = new MemoryStream();
        using var output = new MemoryStream();
        using var tun = new MemoryDevice();
        for (var index = 0; index < 4; index++)
        {
            reg.CheckAuthorization(_ => new() { [(User.UserId, Group.Id)] = session.PeerAccess });
            input.Write(CstpCodec.Encode(CstpFrameType.KeepAlive, []));
            input.Write(CstpCodec.Encode(CstpFrameType.DpdRequest, []));
            input.Write(CstpCodec.Encode(CstpFrameType.DpdResponse, []));
            clock.AdvanceMinute();
            events.Flush();
        }
        input.Write(CstpCodec.Encode(CstpFrameType.Disconnect, []));
        input.Position = 0;
        await CstpTransfer.RunAsync(input, output, tun, session, reg, default);
        await reg.FinishAsync(session);
        events.Flush(force: true);
        Assert.Empty(sent);
    }

    [Fact]
    public async Task RepeatedProtocolFaultsRecordFirstAndOnlyActualWindowRemainder()
    {
        var clock = new ActivityClock();
        List<SyslogActivity> sent = [];
        var events = new DaemonActivities(sent.Add, clock);
        var reg = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, events);
        using var tun = new MemoryDevice();
        var endpoint = new VpnEndpoint(new("Test", 443, "vpn.invalid", "", 1), () => [Group.Name],
            (_, _, _, _) => null, (_, _) => null, tun, reg, events);
        for (int i = 0; i < 3; i++)
        {
            using var input = new MemoryStream("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn=SYNTHETIC_PRIVATE\r\n\r\n"u8.ToArray());
            using var output = new MemoryStream();
            await endpoint.ServeAuthenticatedAsync(input, output, "192.0.2.7", default);
            Assert.StartsWith("HTTP/1.1 401", Encoding.ASCII.GetString(output.ToArray()));
        }
        Assert.Single(sent);
        clock.AdvanceMinute();
        events.Flush();
        clock.AdvanceMinute();
        events.Flush();
        Assert.Equal(["1", "2"], sent.Select(x => x.Fields!["count"]));
        Assert.All(sent, x =>
        {
            Assert.Equal(("vpn-auth", "auth.ticket.denied", 4), (x.AppName, x.EventCode, x.Severity));
            Assert.Equal(DateTimeOffset.UnixEpoch, x.OccurredAt);
            Assert.DoesNotContain("SYNTHETIC_PRIVATE", string.Join(',', x.Fields!.Values));
        });
    }

    [Fact]
    public async Task ExhaustionRecoversOnlyWhenLeaseReleasedAndPacketDropsHaveSeparateCauses()
    {
        List<SyslogActivity> sent = [];
        var events = new DaemonActivities(sent.Add, TimeProvider.System);
        var reg = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, events, sendQueueFrames: 32);
        var user = User with { Group = Group with { AddressPool = "10.50.0.0/30" } };
        var session = Assert.IsType<TunnelConnection>(reg.Start(user, "192.0.2.2", out _));
        for (var i = 0; i < 2; i++)
        {
            Assert.Null(reg.Start(user, "192.0.2.3", out var admission));
            Assert.Equal(TunnelAdmission.PoolExhausted, admission);
        }
        Assert.Equal(("pool.exhausted", 3), (Assert.Single(sent).EventCode, sent[0].Severity));
        reg.RouteToClient(Packet("192.0.2.1", session.Info.Address));
        for (var i = 0; i < 33; i++) reg.RouteToClient(Packet("10.9.1.1", session.Info.Address));
        await reg.FinishAsync(session);
        Assert.Equal(["acl", "queue-full"], sent.Where(x => x.EventCode == "tun.packet.dropped").Select(x => x.Fields!["reasonCode"]));
        Assert.Equal(5, Assert.Single(sent, x => x.EventCode == "pool.recovered").Severity);
    }

    [Fact]
    public async Task QueueReservesCapacityForWarningsAndTalliesLossWithoutWaitingForWriter()
    {
        using var release = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        ConcurrentQueue<string> written = [];
        long[] gaps = new long[8];
        await using var queue = new BufferedSyslogActivities(evt =>
        {
            started.TrySetResult();
            release.Wait(TimeSpan.FromSeconds(10));
            written.Enqueue(evt.EventCode);
        }, (level, n) => gaps[level] += n, capacity: 4);
        try
        {
            queue.Publish(new("vpn-session", "first", 6));
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            for (int i = 0; i < 4; i++) queue.Publish(new("vpn-session", "normal", 6));
            queue.Publish(new("vpn-tun", "reserved", 4));
            queue.Publish(new("vpn-tun", "overflow", 4));
        }
        finally { release.Set(); }
        await queue.DisposeAsync();
        Assert.Equal(["first", "normal", "normal", "normal", "reserved"], written);
        Assert.Equal(1, gaps[6]);
        Assert.Equal(1, gaps[4]);
    }

    [Fact]
    public async Task BatchWriterDrainsImmediatelyAndAccountsForFailedBatchBySeverity()
    {
        using var release = new ManualResetEventSlim();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        List<int> sizes = [];
        long[] gaps = new long[8];
        await using var queue = new BufferedSyslogActivities(_ => throw new InvalidOperationException(),
            (severity, count) => gaps[severity] += count, writeBatch: batch =>
            {
                sizes.Add(batch.Count);
                if (sizes.Count == 1)
                {
                    started.TrySetResult();
                    release.Wait(TimeSpan.FromSeconds(10));
                }
                else throw new IOException("synthetic");
            });
        try
        {
            queue.Publish(new("vpn-session", "first", 6));
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            for (int i = 0; i < 70; i++) queue.Publish(new("vpn-tun", "buffered", i % 2 == 0 ? 4 : 6));
        }
        finally { release.Set(); }
        await queue.DisposeAsync();
        Assert.Equal([1, 64, 6], sizes);
        Assert.Equal(35, gaps[4]);
        Assert.Equal(35, gaps[6]);
    }
}
