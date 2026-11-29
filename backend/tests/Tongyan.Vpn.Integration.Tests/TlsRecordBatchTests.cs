using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Tls12RecordBurstPreservesBoundariesAndFlushesTailAndIdleDpd(bool batch)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        var forward = new Pipe();
        var reverse = new Pipe();
        using var toClient = reverse.Writer.AsStream();
        var groups = new System.Collections.Concurrent.ConcurrentQueue<int>();
        bool observe = false;
        using var recorder = new FrameWriteStream(async (bytes, ct) =>
        {
            if (Volatile.Read(ref observe)) groups.Enqueue(CountTlsRecords(bytes.Span));
            await toClient.WriteAsync(bytes, ct);
        });
        using var serverTransport = new TlsBootstrapTests.Duplex(recorder, forward.Reader.AsStream());
        using var clientTransport = new TlsBootstrapTests.Duplex(forward.Writer.AsStream(), reverse.Reader.AsStream());
        using var certificate = VpnStore.CreateSelfSigned("unit.test");
        var context = SslStreamCertificateContext.Create(certificate, null, offline: true);
        await using var client = new SslStream(clientTransport, false, (_, peer, _, errors) =>
            peer?.GetCertHashString(HashAlgorithmName.SHA256) == certificate.GetCertHashString(HashAlgorithmName.SHA256)
            && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None);
        using var tun = new MemoryDevice();
        long recorded = 0;
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (info, _) => recorded = info.BytesSent, () => { });
        var endpoint = new VpnEndpoint(new("Portal", 443, "unit.test", "", 1), () => [Group.Name],
            (_, _, _, _) => User, (_, _) => User, tun, registry, batchTlsRecords: batch);

        var packets = Enumerable.Range(0, 17).Select(i =>
        {
            byte[] p = Packet("10.9.0.11", "10.50.0.2");
            p[4] = (byte)i;
            return p;
        }).ToArray();
        var serve = endpoint.ServeTlsAsync(serverTransport, "192.0.2.1", () => context, token, established: () =>
        {
            Volatile.Write(ref observe, true);
            foreach (byte[] packet in packets) registry.RouteToClient(packet);
        });
        await client.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "unit.test", EnabledSslProtocols = SslProtocols.Tls12
        }, token);
        using var reader = new BufferedStream(client);
        await PostAsync(client, "/", "<config-auth type=\"init\"/>", token);
        var (_, challenge) = await ReadHttpAsync(reader, token);
        string path = (string)XDocument.Parse(challenge).Descendants("form").Single().Attribute("action")!;
        await PostAsync(client, path, """
            <config-auth type="auth-reply"><group-select>staff</group-select><auth><username>tester</username><password>synthetic</password></auth></config-auth>
            """, token);
        var (_, success) = await ReadHttpAsync(reader, token);
        var cookie = XDocument.Parse(success).Descendants("session-token").Single().Value;
        await client.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn={cookie}\r\n\r\n"), token);
        var (headers, _) = await ReadHttpAsync(reader, token);
        Assert.Equal("HTTP/1.1 200 CONNECTED", headers[0]);
        foreach (var packet in packets)
        {
            var frame = new byte[packet.Length + CstpCodec.HeaderSize];
            await reader.ReadExactlyAsync(frame, token);
            Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, packet), frame);
        }
        Assert.Equal(batch ? new[] { 8, 8, 1 } : Enumerable.Repeat(1, 17).ToArray(), groups.ToArray());
        byte[] probe = [7, 9];
        await client.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, probe), token);
        var reply = new byte[CstpCodec.HeaderSize + 2];
        await reader.ReadExactlyAsync(reply, token);
        Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, probe), reply);
        Assert.Equal(1, groups.Last());
        Volatile.Write(ref observe, false);
        await client.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
        await serve.WaitAsync(token);
        Assert.Equal(packets.Sum(p => p.Length), recorded);
    }

    private static int CountTlsRecords(ReadOnlySpan<byte> bytes)
    {
        int count = 0;
        while (!bytes.IsEmpty)
        {
            Assert.True(bytes.Length >= 5);
            Assert.Equal(23, bytes[0]);
            Assert.Equal(3, bytes[1]);
            Assert.Equal(3, bytes[2]);
            int length = 5 + BinaryPrimitives.ReadUInt16BigEndian(bytes[3..]);
            Assert.InRange(length, 5, bytes.Length);
            bytes = bytes[length..];
            count++;
        }
        return count;
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, false, true)]
    public async Task TlsRecordBatchFailureOrCancellationCountsOnlyCommittedPayloads(bool cancel, bool alertDuringBurst, bool reuse)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var host = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var budget = new SendBufferBudget(reuse ? 32768 : 16384);
        int submissions = 0;
        using var socket = new FrameWriteStream((_, ct) =>
        {
            if (++submissions == (alertDuringBurst ? 3 : 2))
            {
                if (!cancel) throw new IOException("synthetic");
                host.Cancel();
                ct.ThrowIfCancellationRequested();
            }
            return ValueTask.CompletedTask;
        });
        using var wire = new TlsRecordBatchStream(socket, budget) { ReuseBatchLease = reuse };
        // 合成 TLS 记录仅用于精准地在第二次底层提交时注入故障；真实 TLS 由上面的端到端测试覆盖。
        int encryptedFrames = 0;
        using var tls = new FrameWriteStream(async (bytes, ct) =>
        {
            // 第三个 DATA 加密前模拟读侧 TLS 告警。前两帧已随告警提交，本批余下帧随后失败。
            if (++encryptedFrames == 3 && alertDuringBurst)
                await wire.WriteAsync(new byte[] { 21, 3, 3, 0, 2, 1, 0 }, ct);
            byte[] record = new byte[5 + bytes.Length];
            record[0] = 23; record[1] = 3; record[2] = 3;
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3), (ushort)bytes.Length);
            bytes.CopyTo(record.AsMemory(5));
            await wire.WriteAsync(record, ct);
        });
        using var tun = new MemoryDevice();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var probe = session.WriterProbe = new TlsWriterProbe();
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var inputWriter = input.Writer.AsStream();
        try
        {
            for (int i = 0; i < 12; i++) Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [1, 2, 3]));
            var transfer = CstpTransfer.RunAsync(reader, tls, tun, session, registry, host.Token, tlsBatches: wire, tlsWriterTrial: true);
            if (cancel) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transfer);
            else await Assert.ThrowsAsync<IOException>(() => transfer);
            Assert.Equal(alertDuringBurst ? 6 : 24, session.Sent);
            Assert.Equal(alertDuringBurst ? 3 : 2, submissions);
            var timings = probe.Snapshot();
            Assert.Equal(alertDuringBurst ? 8 : 12, timings.SslWrite.Count);
            Assert.Equal(alertDuringBurst ? 2 : 0, timings.WireDuringBatch.Count);
            Assert.Equal(alertDuringBurst ? 1 : 2, timings.WireBatchEnd.Count);
            // 最后一次提交同步抛错，未返回操作句柄，不进入已返回调用的分母。
            Assert.Equal(timings.WireBatchEnd.Count - 1, timings.BatchSendCall.Count);
            Assert.Equal(0, timings.BatchSendPending.Count);
            Assert.Equal(0, timings.WireDirect.Count);
            Assert.Equal(0, budget.UsedBytes);
            Assert.Equal(reuse ? 1 : 0, wire.ReusedBatchLeases);
            Assert.False(wire.TryBeginBatch());
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public async Task BatchSendProbeSeparatesPendingTimeFromTheOriginalTransportCall()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var probe = session.WriterProbe = new TlsWriterProbe();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var socket = new FrameWriteStream((_, token) => new ValueTask(release.Task.WaitAsync(token)));
        using var wire = new TlsRecordBatchStream(socket);
        wire.BindConnection(session);
        try
        {
            Assert.True(wire.TryBeginBatch());
            await wire.WriteAsync(new byte[] { 23, 3, 3, 0, 1, 42 }, deadline.Token);
            var sending = wire.EndBatchAsync(true, deadline.Token);
            var active = probe.Snapshot();
            Assert.False(sending.IsCompleted);
            Assert.Equal(1, active.BatchSendCall.Count);
            Assert.Equal(0, active.BatchSendPending.Count);
            release.SetResult();
            await sending;
            var finished = probe.Snapshot();
            Assert.Equal(1, finished.WireBatchEnd.Count);
            Assert.Equal(1, finished.BatchSendCall.Count);
            Assert.Equal(1, finished.BatchSendPending.Count);
            Assert.True(finished.WireBatchEnd.TotalUs >= finished.BatchSendPending.TotalUs);
        }
        finally
        {
            release.TrySetResult();
            await registry.FinishAsync(session);
        }
    }

    [Fact]
    public async Task TlsWriterTrialCanObserveAnInFlightDirectWriteAfterLogin()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        using var tun = new MemoryDevice();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var inputWriter = input.Writer.AsStream();
        var entered = new TaskCompletionSource<TlsWriterProbe?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var socket = new FrameWriteStream(async (_, ct) =>
        {
            entered.TrySetResult(TlsWriterProbe.CurrentWriter);
            await release.Task.WaitAsync(ct);
        });
        using var wire = new TlsRecordBatchStream(socket);
        var transfer = CstpTransfer.RunAsync(reader, wire, tun, session, registry, token, tlsBatches: wire, tlsWriterTrial: true);
        try
        {
            // 会话与写者已经启动，此时打开诊断。发送进程内合成单帧，确认计时覆盖异步完成。
            var probe = session.WriterProbe = new TlsWriterProbe();
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [1, 2, 3]));
            Assert.Same(probe, await entered.Task.WaitAsync(token));
            // 底层提交暂停时来自 TUN 的首遇队满应归入 socket 阶段，不能重复计入外层 SslWrite。
            for (int i = 0; i < SendQueueOptions.DefaultFrames; i++)
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [4]));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [4], firstTunAttempt: true));
            var active = probe.Snapshot();
            Assert.Equal(1, active.FullSocketSubmit);
            Assert.Equal(0, active.FullSslWrite);
            Assert.Equal(0, active.SslWrite.Count);
            Assert.Equal(0, active.WireDirect.Count);
            session.CloseOutbound();
            release.SetResult();
            await transfer.WaitAsync(token);
            var completed = probe.Snapshot();
            Assert.Equal(1, completed.SslWrite.Count);
            Assert.Equal(1, completed.WireDirect.Count);
            Assert.Equal(0, completed.WireDuringBatch.Count);
            Assert.Equal(0, completed.WireBatchEnd.Count);
            Assert.True(completed.SslWrite.TotalUs >= completed.WireDirect.TotalUs);
        }
        finally
        {
            release.TrySetResult();
            await registry.FinishAsync(session);
        }
    }

    [Fact]
    public async Task TlsRecordBatchFlushesPriorRecordsBeforeAlertsAndFallsBackAtBudgetLimit()
    {
        var output = new MemoryStream();
        var budget = new SendBufferBudget(16384);
        using var first = new TlsRecordBatchStream(output, budget);
        using var second = new TlsRecordBatchStream(new MemoryStream(), budget);
        Assert.True(first.TryBeginBatch());
        Assert.False(second.TryBeginBatch());
        byte[] data = [23, 3, 3, 0, 1, 99], alert = [21, 3, 3, 0, 2, 1, 0];
        await first.WriteAsync(data);
        Assert.Equal(0, output.Length);
        await first.WriteAsync(alert);
        Assert.Equal(data.Concat(alert), output.ToArray());
        await first.WriteAsync(data);
        await first.EndBatchAsync(false, default);
        Assert.Equal(data.Concat(alert), output.ToArray());
        Assert.Equal(output.Length, first.Committed);
        Assert.Equal(0, budget.UsedBytes);
        Assert.True(second.TryBeginBatch());
        await second.EndBatchAsync(true, default);
        Assert.False(SendQueueOptions.ParseTlsBatch(null));
        Assert.True(SendQueueOptions.ParseTlsBatch("8"));
        Assert.Throws<InvalidTlsBatchConfigurationException>(() => SendQueueOptions.ParseTlsBatch("1000"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TlsBatchErasesEarlierFlushAndFailedTailWhenReturningLease(bool reuse)
    {
        const int capacity = 16 * 1024;
        var pool = ArrayPool<byte>.Create(capacity, 1);
        byte[] slot = pool.Rent(capacity);
        Array.Fill(slot, (byte)0xaa);
        pool.Return(slot);
        int writes = 0;
        using var socket = new FrameWriteStream((_, _) =>
            ++writes == 1 ? ValueTask.CompletedTask : ValueTask.FromException(new IOException("synthetic")));
        var budget = new SendBufferBudget(reuse ? 2 * capacity : capacity);
        using var wire = new TlsRecordBatchStream(socket, budget, pool) { ReuseBatchLease = reuse };
        Assert.True(wire.TryBeginBatch());
        Assert.Equal(capacity, budget.UsedBytes);
        byte[] record = [23, 3, 3, 0, 2, 1, 2];
        var first = wire.WriteAsync(record);
        Assert.True(first.IsCompletedSuccessfully);
        await first;
        await wire.WriteAsync(record);
        if (reuse)
            Assert.True(await wire.EndBatchAsync(true, default, reuseIfAvailable: true));
        else
            await wire.FlushAsync(default);
        await wire.WriteAsync(record);
        await Assert.ThrowsAsync<IOException>(() => wire.EndBatchAsync(true, default).AsTask());
        Assert.Equal(2 * record.Length, wire.Committed);
        Assert.Equal(1, wire.TransportWrites);
        Assert.Equal(0, budget.UsedBytes);
        Assert.False(wire.TryBeginBatch());

        // 独立池保证没有别的会话重租数组。较短的失败尾部不能覆盖先前更长的清理范围。
        byte[] returned = pool.Rent(capacity);
        try
        {
            Assert.Same(slot, returned);
            Assert.False(returned.AsSpan(0, 2 * record.Length).ContainsAnyExcept((byte)0));
            Assert.False(returned.AsSpan(2 * record.Length).ContainsAnyExcept((byte)0xaa));
        }
        finally { pool.Return(returned); }
    }

    [Fact]
    public async Task TlsBatchCancellationWhileWaitingForWriteGatePreservesPendingBatch()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var canceledWait = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var writing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var output = new MemoryStream();
        using var socket = new FrameWriteStream(async (bytes, token) =>
        {
            writing.TrySetResult();
            await release.Task.WaitAsync(token);
            await output.WriteAsync(bytes, token);
        });
        using var wire = new TlsRecordBatchStream(socket);
        Assert.True(wire.TryBeginBatch());
        byte[] first = [23, 3, 3, 0, 1, 10], second = [23, 3, 3, 0, 1, 20], alert = [21, 3, 3, 0, 2, 1, 0];
        await wire.WriteAsync(first, deadline.Token);
        var sendingAlert = wire.WriteAsync(alert, deadline.Token);
        try
        {
            await writing.Task.WaitAsync(deadline.Token);
            var canceled = wire.WriteAsync(first, canceledWait.Token);
            var waiting = wire.WriteAsync(second, deadline.Token);
            Assert.False(waiting.IsCompleted);
            await canceledWait.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.AsTask());
            release.SetResult();
            await sendingAlert;
            await waiting;
            await wire.EndBatchAsync(true, deadline.Token);
            Assert.Equal(first.Concat(alert).Concat(second), output.ToArray());
            Assert.Equal(output.Length, wire.Committed);
            Assert.Equal(3, wire.TransportWrites);
        }
        finally { release.TrySetResult(); }
    }

    [Theory]
    [InlineData(32768, 16, 16)]
    [InlineData(32767, 16, 8)]
    [InlineData(16383, 16, 0)]
    [InlineData(32768, 8, 8)]
    public async Task TlsBatchRespectsProcessBudgetAndReturnsActualLimit(int budgetBytes, int request, int expected)
    {
        var budget = new SendBufferBudget(budgetBytes);
        using var wire = new TlsRecordBatchStream(new MemoryStream(), budget);
        Assert.Equal(expected != 0, wire.TryBeginBatch(request, out int actual));
        Assert.Equal(expected, actual);
        Assert.Equal(actual * 2048, budget.UsedBytes);
        byte[] record = [23, 3, 3, 0, 1, 42];
        await wire.WriteAsync(record);
        Assert.Equal(actual == 0 ? 1 : 0, wire.TransportWrites);
        if (actual != 0) await wire.EndBatchAsync(true, default);
        Assert.Equal(1, wire.TransportWrites);
        Assert.Equal(record.Length, wire.Committed);
        Assert.Equal(0, budget.UsedBytes);
    }

    [Fact]
    public async Task TlsBatchSwitchTakesEffectAtNextBurstAndControlFlushesItsPrefix()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var tun = new MemoryDevice();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        session.TlsBatchFrameLimit = 16;
        var sizes = new List<int>();
        int sent = 0, encrypted = 0;
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var socket = new FrameWriteStream((bytes, _) =>
        {
            int count = CountTlsRecords(bytes.Span);
            sizes.Add(count);
            if ((sent += count) == 29) received.TrySetResult();
            return ValueTask.CompletedTask;
        });
        using var wire = new TlsRecordBatchStream(socket) { ReuseBatchLease = true };
        using var tls = new FrameWriteStream((bytes, token) =>
        {
            // 第一个批次未满时降回 8；这次切档只作用于下一批。
            if (++encrypted == 3) session.TlsBatchFrameLimit = 8;
            byte[] record = new byte[5 + bytes.Length];
            record[0] = 23; record[1] = 3; record[2] = 3;
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3), (ushort)bytes.Length);
            bytes.CopyTo(record.AsMemory(5));
            return wire.WriteAsync(record, token);
        });
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var inputWriter = input.Writer.AsStream();
        try
        {
            byte[] data = new byte[1200];
            for (int i = 0; i < 29; i++)
            {
                var queued = i == 17 ? session.QueueOutbound(CstpFrameType.DpdResponse, [1])
                    : session.QueueOutbound(CstpFrameType.Data, data);
                Assert.Equal(OutboundQueueResult.Accepted, queued);
            }
            var transfer = CstpTransfer.RunAsync(reader, tls, tun, session, registry, deadline.Token, tlsBatches: wire);
            await received.Task.WaitAsync(deadline.Token);
            session.CloseOutbound();
            await transfer.WaitAsync(deadline.Token);
            Assert.Equal(new[] { 16, 2, 8, 3 }, sizes);
            Assert.Equal(4, wire.TransportWrites);
            // 降档和控制帧均中止续租。最后一对已就绪的 8/3 记录复用一份租约。
            Assert.Equal(1, wire.ReusedBatchLeases);
            Assert.Equal(28 * data.Length, session.Sent);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Theory]
    [InlineData(true, 65536, false, 3)]
    [InlineData(true, 16384 + TrackingFramePool.ExtraBytes, false, 0)]
    [InlineData(false, 65536, false, 0)]
    [InlineData(true, 65536, true, 0)]
    public async Task ConsecutiveReadyDataBatchesReturnTheirLeaseAtLeastEveryTwoSubmissions(
        bool reuse, int budgetBytes, bool disableDuringSubmit, int expectedReuses)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var tun = new MemoryDevice();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        var budget = new SendBufferBudget(budgetBytes);
        var pool = new TrackingFramePool();
        var sizes = new List<int>();
        Action? afterFirstSubmit = null;
        using var socket = new FrameWriteStream((bytes, _) =>
        {
            sizes.Add(CountTlsRecords(bytes.Span));
            if (sizes.Count == 1) afterFirstSubmit?.Invoke();
            return ValueTask.CompletedTask;
        });
        using var wire = new TlsRecordBatchStream(socket, budget, pool) { ReuseBatchLease = reuse };
        if (disableDuringSubmit) afterFirstSubmit = () => wire.ReuseBatchLease = false;
        byte[] record = [23, 3, 3, 0, 1, 42];
        using var tls = new FrameWriteStream((_, ct) => wire.WriteAsync(record, ct));
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var inputWriter = input.Writer.AsStream();
        try
        {
            for (int i = 0; i < 49; i++)
            {
                var type = i == 32 ? CstpFrameType.DpdRequest : CstpFrameType.Data;
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(type, [42]));
            }
            // 所有写入同步完成后，读者和空队列上的写者才会挂起，此时不能再保留密文租约。
            var transfer = CstpTransfer.RunAsync(reader, tls, tun, session, registry, deadline.Token, tlsBatches: wire);
            Assert.Equal(new[] { 8, 8, 8, 8, 1, 8, 8 }, sizes);
            Assert.Equal(48, session.Sent);
            Assert.Equal(expectedReuses, wire.ReusedBatchLeases);
            Assert.Equal(6 - expectedReuses, pool.Rents);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, pool.InvalidReturns);
            Assert.Equal(0, budget.UsedBytes);
            session.CloseOutbound();
            await transfer.WaitAsync(deadline.Token);
        }
        finally { await registry.FinishAsync(session); }
    }
}
