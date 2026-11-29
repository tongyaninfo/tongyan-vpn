using System.IO.Pipelines;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task AuditSeparatesConcurrentSameNatSessionsAndRecordsOnlyDeliveredOutboundData()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-cstp-audit-").FullName, workerId: 2);
        store.Migrate();
        // 仅预置已认证身份，实际使用生产 StartTunnel、批量写入、EndTunnel 和审计查询路径。
        using (var db = new SqliteConnection(new SqliteConnectionStringBuilder
                   { DataSource = Path.Combine(store.DataDirectory, "vpn.sqlite3"), Pooling = false }.ToString()))
        {
            db.Open();
            using var seed = db.CreateCommand();
            seed.CommandText = """
                INSERT INTO users(id,username,role,enabled,password_hash,revision) VALUES(21,'tester','User',1,'fixture',1);
                INSERT INTO vpn_groups(id,name,address_pool,dns,routes,excluded_routes,allowed_networks,
                    timeout_minutes,full_tunnel,mtu,max_sessions,enabled,revision)
                    VALUES(10,'staff','10.50.0.0/29','[]','["10.9.0.0/16"]','[]','["10.9.0.0/16"]',30,0,1400,2,1,1);
                INSERT INTO memberships(user_id,group_id) VALUES(21,10);
                """;
            seed.ExecuteNonQuery();
        }
        var audit = new SessionResourceAudit(new FakeClock(), store.WriteSessionAuditBatch, _ => { });
        var bothTransferring = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int reachedTransfer = 0;
        long id = 30;
        var registry = new TunnelRegistry(() => Interlocked.Increment(ref id),
            (s, policy, revision) => store.StartTunnel(s, policy, revision, collectResources: true),
            store.EndTunnel, () => throw new InvalidOperationException("Audit session persistence failed."), audit);
        var user = Assert.IsType<VpnIdentity>(store.ValidateVpnAccess("21", "staff"));
        const string nat = "198.51.100.8";
        var first = Assert.IsType<TunnelConnection>(registry.Start(user, nat, out _));
        var second = Assert.IsType<TunnelConnection>(registry.Start(user, nat, out _));
        Assert.Equal(2, registry.Active().Length);
        Assert.Equal((first.Info.UserId, first.Info.RemoteAddress), (second.Info.UserId, second.Info.RemoteAddress));
        Assert.NotEqual(first.Info.Address, second.Info.Address);
        Assert.NotEqual(first.Info.Id, second.Info.Id);

        using var device = new BusyAddressDevice();
        await Task.WhenAll(Transfer(first, "10.9.0.21", 2), Transfer(second, "10.9.0.22", 1));
        Verify(first.Info.Id, "10.9.0.21", 2);
        Verify(second.Info.Id, "10.9.0.22", 1);
        var account = Assert.Single(store.QuerySessionAuditAccounts(new(UserId: user.UserId), 1, 20).Items);
        Assert.Equal(2, account.SessionCount);
        // 前两个连接均已释放，重连拿回原地址也应建立一条独立的零访问记录。
        var reconnect = Assert.IsType<TunnelConnection>(registry.Start(user, nat, out _));
        Assert.Equal(first.Info.Address, reconnect.Info.Address);
        Assert.NotEqual(first.Info.Id, reconnect.Info.Id);
        await registry.FinishAsync(reconnect);
        var empty = store.QuerySessionResources(reconnect.Info.Id, new(), 1, 20);
        Assert.Empty(empty.Resources.Items);
        Assert.Equal("complete", empty.Session.AuditState);
        Assert.Equal(0, empty.Session.TargetCount);
        Verify(first.Info.Id, "10.9.0.21", 2);

        void Verify(string sessionId, string ownTarget, int sharedPackets)
        {
            var detail = store.QuerySessionResources(sessionId, new(), 1, 20);
            Assert.Equal(("complete", nat, user.Username, user.Group.Name),
                (detail.Session.AuditState, detail.Session.RemoteAddress, detail.Session.Username, detail.Session.GroupName));
            var targets = detail.Resources.Items.ToDictionary(s => s.TargetIp);
            Assert.Equal(2, targets.Count);
            Assert.Equal((long)sharedPackets, targets["10.9.0.11"].Packets);
            Assert.Equal(20L * sharedPackets, targets["10.9.0.11"].Bytes);
            Assert.Equal(1L, targets[ownTarget].Packets);
        }

        async Task Transfer(TunnelConnection session, string ownTarget, int repeated)
        {
            var input = new Pipe();
            var output = new Pipe();
            using var sender = input.Writer.AsStream();
            using var receiver = output.Reader.AsStream();
            using var serverInput = input.Reader.AsStream();
            using var serverOutput = output.Writer.AsStream();
            var transferring = CstpTransfer.RunAsync(serverInput, serverOutput, device, session, registry, token);
            string address = session.Info.Address;
            for (int i = 0; i < repeated; i++) await SendPacket(address, "10.9.0.11");
            if (Interlocked.Increment(ref reachedTransfer) == 2) bothTransferring.SetResult();
            await bothTransferring.Task.WaitAsync(token);
            await SendPacket(address, ownTarget);
            await SendPacket(address, "10.9.0.99"); // 已授权，但 TUN 繁忙。
            await SendPacket(address, "203.0.113.9"); // 组 ACL 拒绝。
            await SendPacket("192.0.2.9", ownTarget); // 内层源地址不属于会话。
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.KeepAlive, []), token);
            var inbound = Packet("10.9.0.71", address);
            registry.RouteToClient(inbound);
            var reply = new byte[CstpCodec.HeaderSize + inbound.Length];
            await receiver.ReadExactlyAsync(reply, token);
            Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, inbound), reply);
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transferring;
            await registry.FinishAsync(session);

            async Task SendPacket(string src, string dst) =>
                await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, Packet(src, dst)), token);
        }
    }

    [Fact]
    public async Task AuditPreservesUtcMinuteBoundariesAndRetriesTheSameUnacknowledgedBatch()
    {
        var start = new DateTimeOffset(2026, 1, 1, 23, 59, 59, TimeSpan.Zero);
        var clock = new FakeClock { Current = start };
        var attempts = new List<SessionAuditBatch>();
        var audit = new SessionResourceAudit(clock, batch =>
        {
            attempts.Add(batch);
            if (attempts.Count == 1) throw new IOException("synthetic lost acknowledgement");
        }, _ => { });
        var session = audit.Start("41");
        var packet = Packet("10.50.0.2", "10.9.0.11");
        session.Record(packet);
        clock.Current = start.AddMilliseconds(100);
        session.Record(packet);
        await audit.CheckpointAsync(default);
        Assert.Equal(1, audit.Status().WriteFailures);
        Assert.Equal(1, audit.Status().PendingBatches);
        clock.Current = start.AddSeconds(1);
        session.Record(packet);
        Assert.True(await audit.FinishAsync(session));

        Assert.Equal(3, attempts.Count);
        Assert.Same(attempts[0], attempts[1]);
        Assert.All(attempts, batch => Assert.Equal("41", batch.SessionId));
        Assert.Equal(new long[] { 1, 1, 2 }, attempts.Select(batch => batch.Sequence));
        var first = Assert.Single(attempts[0].Resources);
        var next = Assert.Single(attempts[2].Resources);
        Assert.Equal((start, start.AddMilliseconds(100), 2L, 40L),
            (first.FirstSeenUtc, first.LastSeenUtc, first.Packets, first.Bytes));
        Assert.Equal(start.AddSeconds(-59), first.MinuteUtc);
        Assert.Equal(start.AddSeconds(1), next.MinuteUtc);
        Assert.Equal(1L, next.Packets);
        Assert.Equal(0, audit.Status().PendingBatches);
        Assert.Equal(clock.Current, audit.Status().LastSuccessUtc);
    }

    [Fact]
    public async Task AuditMarksCapacityLossAndFailedFinalWriteWithoutInventingVisits()
    {
        var batches = new List<SessionAuditBatch>();
        var audit = new SessionResourceAudit(TimeProvider.System, batches.Add, _ => { }, keysPerSession: 1);
        var a = audit.Start("11");
        a.Record(Packet("10.50.0.2", "10.9.0.11"));
        a.Record(Packet("10.50.0.2", "10.9.0.12"));
        a.Record(Packet("10.50.0.2", "10.9.0.11"));
        await audit.CheckpointAsync(default);
        var batch = Assert.Single(batches);
        Assert.Equal(("11", true), (batch.SessionId, batch.HasGap));
        Assert.Equal(2L, Assert.Single(batches[0].Resources).Packets);
        Assert.Equal(1L, audit.Status().DroppedPackets);
        Assert.False(await audit.FinishAsync(a));
        Assert.True(await audit.FinishAsync(audit.Start("12")));
        Assert.Single(batches);

        var errors = new SessionResourceAudit(TimeProvider.System, _ => throw new IOException("synthetic"), _ => { });
        var b = errors.Start("13");
        b.Record(Packet("10.50.0.2", "10.9.0.11"));
        Assert.False(await errors.FinishAsync(b));
        Assert.Equal(2L, errors.Status().WriteFailures);
        Assert.Equal(1L, errors.Status().FinalFlushFailures);
        Assert.Equal(0L, errors.Status().DroppedPackets);
        var ipc = new IpcEndpoint(new TunnelRegistry(() => 42, (_, _, _) => { }, (_, _) => { }, () => { }), resourceAudit: errors);
        var response = await ipc.ExecuteAsync(new("1", "audit.resources.status"), default);
        Assert.Equal(errors.Status(), response.ResourceAudit);
    }

    [Fact]
    public async Task AuditFinalFlushWaitsForInFlightRowsAndIncludesPacketsDuringSlowWrite()
    {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var batches = new List<SessionAuditBatch>();
        var audit = new SessionResourceAudit(new FakeClock(), batch =>
        {
            if (batches.Count == 0)
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
            }
            batches.Add(batch);
        }, _ => { });
        var a = audit.Start("15");
        var packet = Packet("10.50.0.2", "10.9.0.11");
        a.Record(packet);
        var checkpoint = Task.Run(() => audit.CheckpointAsync(default));
        Task<bool> finish;
        try
        {
            Assert.True(entered.Wait(TimeSpan.FromSeconds(3)));
            a.Record(packet);
            // 另一会话未转发过数据，可以独立确认零访问。
            Assert.True(await audit.FinishAsync(audit.Start("16")).WaitAsync(TimeSpan.FromSeconds(1)));
            finish = audit.FinishAsync(a);
            Assert.False(finish.IsCompleted);
        }
        finally { release.Set(); }
        await checkpoint;
        Assert.True(await finish);
        Assert.Equal(2, batches.Count);
        Assert.Equal(2, batches.SelectMany(b => b.Resources).Sum(row => row.Packets));
        Assert.Equal(0, audit.Status().FinalFlushFailures);
    }

    private sealed class BusyAddressDevice : ITunnelDevice
    {
        public bool TryWrite(ReadOnlySpan<byte> packet) => packet[19] != 99;
        public int ReadPacket(byte[] buffer) => throw new NotSupportedException();
        public void Dispose() { }
    }
}
