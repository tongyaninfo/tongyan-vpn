using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipelines;
using System.Threading.Channels;
using Tongyan.Vpn.Daemon.Common;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DtlsSendsOnlyIpPayloadOnceAndTlsDataResumesOriginalWriter(bool initialPressure)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var pool = new TrackingFramePool();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _, _) => { }, () => { },
            resourceAudit: null, framePool: pool);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        using var device = new MemoryDevice();
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var sender = input.Writer.AsStream();
        var tls = Channel.CreateUnbounded<byte[]>();
        using var writer = new FrameWriteStream((bytes, _) =>
        {
            tls.Writer.TryWrite(bytes.ToArray());
            return ValueTask.CompletedTask;
        });
        var dtls = new ObservedTrialDataPath(initialPressure: initialPressure);
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, token, dtls: dtls);
        try
        {
            // 单包 UDP 拥塞只丢本帧，下一包仍走 UDP；TLS 收到的第一帧应是后面的 DPD 响应。
            if (initialPressure) registry.RouteToClient(Packet("10.9.0.13", session.Info.Address));
            var first = Packet("10.9.0.11", session.Info.Address);
            registry.RouteToClient(first);
            Assert.Equal(first, await dtls.Sent.Reader.ReadAsync(token));
            byte[] probe = [0x97, 0x30];
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, probe), token);
            Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, probe), await tls.Reader.ReadAsync(token));
            Assert.Equal(0, dtls.TlsDataObservations);

            var upstream = Packet(session.Info.Address, "10.9.0.11");
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, upstream), token);
            Assert.Equal(upstream, await device.Written.Reader.ReadAsync(token));
            Assert.Equal(1, dtls.TlsDataObservations);
            var next = Packet("10.9.0.12", session.Info.Address);
            registry.RouteToClient(next);
            Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, next), await tls.Reader.ReadAsync(token));
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transfer.WaitAsync(token);
            Assert.False(dtls.Sent.Reader.TryRead(out _));
            Assert.False(tls.Reader.TryRead(out _));
            Assert.Equal(first.Length + next.Length, session.Sent);
            Assert.Equal(initialPressure ? 1 : 0, session.Dropped);
            Assert.Equal(2, session.Snapshot().SendDiagnostics!.TlsWriteCount);
        }
        finally
        {
            await deadline.CancelAsync();
            try { await transfer; } catch (OperationCanceledException) { }
            await registry.FinishAsync(session);
        }
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Fact]
    public async Task ActivationDuringTlsBurstSendsEachPacketOnJustOneChannel()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        using var device = new MemoryDevice();
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var sender = input.Writer.AsStream();
        using var transport = new MemoryStream();
        using var wire = new TlsRecordBatchStream(transport, new SendBufferBudget(16384));
        var encrypted = new List<byte>();
        var dtls = new ObservedTrialDataPath(() => encrypted.Count != 0);
        using var writer = new FrameWriteStream(async (bytes, ct) =>
        {
            encrypted.Add(bytes.Span[CstpCodec.HeaderSize]);
            byte[] record = new byte[5 + bytes.Length];
            record[0] = 23; record[1] = 3; record[2] = 3;
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3), checked((ushort)bytes.Length));
            bytes.CopyTo(record.AsMemory(5));
            await wire.WriteAsync(record, ct);
        });
        // 已经开始提交的 TLS 批次保持原通道与顺序；下一批之前重新读取 DTLS 状态。
        for (byte index = 0; index < 10; index++)
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [index]));
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, token, tlsBatches: wire, dtls: dtls);
        try
        {
            Assert.Equal(new byte[] { 8 }, await dtls.Sent.Reader.ReadAsync(token));
            Assert.Equal(new byte[] { 9 }, await dtls.Sent.Reader.ReadAsync(token));
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transfer.WaitAsync(token);
            Assert.Equal(Enumerable.Range(0, 8).Select(i => (byte)i), encrypted);
            Assert.Equal(8, CountTlsRecords(transport.ToArray()));
            Assert.Equal(8, session.Snapshot().SendDiagnostics!.TlsWriteCount);
            Assert.Equal(10, session.Sent);
            Assert.False(dtls.Sent.Reader.TryRead(out _));
        }
        finally
        {
            await deadline.CancelAsync();
            try { await transfer; } catch (OperationCanceledException) { }
            await registry.FinishAsync(session);
        }
    }

    private sealed class ObservedTrialDataPath(Func<bool>? ready = null, bool initialPressure = false) : IDtlsTrialDataPath
    {
        private int observations;
        private bool dropNext = initialPressure;
        internal readonly Channel<byte[]> Sent = Channel.CreateUnbounded<byte[]>();
        internal int TlsDataObservations => Volatile.Read(ref observations);
        public void ObserveTlsData() => Interlocked.Increment(ref observations);
        public DtlsSendResult TrySendData(ReadOnlySpan<byte> payload)
        {
            if (TlsDataObservations != 0 || ready?.Invoke() == false) return DtlsSendResult.UseTls;
            if (dropNext)
            {
                dropNext = false;
                return DtlsSendResult.Dropped;
            }
            Assert.True(Sent.Writer.TryWrite(payload.ToArray()));
            return DtlsSendResult.Sent;
        }
    }

    [Fact]
    public async Task DownlinkAndDpdEachWriteOneCompleteFrameFromDirtyOversizedBuffers()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var pool = new TrackingFramePool();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _, _) => { }, () => { },
            resourceAudit: null, framePool: pool);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        using var device = new MemoryDevice();
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var sender = input.Writer.AsStream();
        var writes = Channel.CreateUnbounded<byte[]>();
        using var writer = new FrameWriteStream((bytes, _) =>
        {
            writes.Writer.TryWrite(bytes.ToArray());
            return ValueTask.CompletedTask;
        });
        var first = Packet("10.9.0.11", session.Info.Address);
        var second = Packet("10.9.0.12", session.Info.Address);
        byte[] expectedFirst = CstpCodec.Encode(CstpFrameType.Data, first);
        registry.RouteToClient(first);
        registry.RouteToClient(second);
        // 模拟 TUN 对下一包复用读取缓冲，已排队的包必须保留原内容。
        Array.Fill(first, (byte)0x77);
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, token);
        try
        {
            byte[] probe = [0xca, 0xfe];
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.DpdRequest, probe), token);
            Assert.Equal(expectedFirst, await writes.Reader.ReadAsync(token));
            Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, second), await writes.Reader.ReadAsync(token));
            Assert.Equal(CstpCodec.Encode(CstpFrameType.DpdResponse, probe), await writes.Reader.ReadAsync(token));
            await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transfer.WaitAsync(token);
            Assert.False(writes.Reader.TryRead(out _));
            Assert.Equal(first.Length + second.Length, session.Sent);
            var stats = session.Snapshot().SendDiagnostics!;
            Assert.Equal(3, stats.TlsWriteCount);
            Assert.True(stats.TlsWriteMaxMs >= stats.TlsWriteAverageMs);
        }
        finally
        {
            await deadline.CancelAsync();
            try { await transfer; } catch (OperationCanceledException) { }
            await registry.FinishAsync(session);
        }
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Theory]
    [InlineData("disconnect")]
    [InlineData("cancel")]
    [InlineData("cancel-after-write")]
    [InlineData("write-failure")]
    [InlineData("close-queue")]
    public async Task EndingDuringAWriteReturnsInFlightAndQueuedBuffers(string ending)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var host = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var pool = new TrackingFramePool();
        int slotBytes = Group.Mtu + CstpCodec.HeaderSize + TrackingFramePool.ExtraBytes;
        var budget = new SendBufferBudget(33L * slotBytes);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _, _) => { }, () => { },
            resourceAudit: null, framePool: pool, sendQueueFrames: 32, sendBufferBudget: budget);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        Assert.Equal(0, pool.Rents);
        var packet = Packet("10.9.0.11", session.Info.Address);
        for (int i = 0; i < 3; i++) registry.RouteToClient(packet);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var writer = new FrameWriteStream(async (_, token) =>
        {
            started.TrySetResult();
            // 底层写入可在取消请求抵达后才报告成功，下一帧不能再开始写入。
            await release.Task.WaitAsync(ending == "cancel-after-write" ? deadline.Token : token);
        });
        using var device = new MemoryDevice();
        var input = new Pipe();
        using var reader = input.Reader.AsStream();
        using var sender = input.Writer.AsStream();
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, host.Token);
        try
        {
            await started.Task.WaitAsync(deadline.Token);
            // 第一帧仍由 WriteAsync 持有，另外两帧由队列持有。
            Assert.Equal(3, pool.Outstanding);
            Assert.Equal(2, session.OutboundCount);
            // 在途写入保持阻塞；32 个 DATA 排队后继续投递 DATA 不再增加底层租约。
            for (int i = 0; i < 30; i++) registry.RouteToClient(packet);
            registry.RouteToClient(packet);
            Assert.Equal(32, session.OutboundCount);
            Assert.Equal(33, pool.Rents);
            Assert.Equal(33, pool.Outstanding);
            Assert.Equal(33L * slotBytes, budget.UsedBytes);
            Assert.Equal(1, session.Dropped);
            if (ending == "write-failure")
            {
                release.SetException(new IOException("synthetic write failure"));
                await Assert.ThrowsAsync<IOException>(() => transfer.WaitAsync(deadline.Token));
            }
            else if (ending == "disconnect")
            {
                await sender.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), deadline.Token);
                await transfer.WaitAsync(deadline.Token);
            }
            else if (ending == "close-queue")
            {
                // 关闭者只回收队列里的帧，正在写入的那一帧仍归发送循环持有。
                session.CloseOutbound();
                session.CloseOutbound();
                Assert.Equal(1, pool.Outstanding);
                Assert.Equal(slotBytes, budget.UsedBytes);
                registry.RouteToClient(packet);
                Assert.Equal(33, pool.Rents);
                release.SetResult();
                await transfer.WaitAsync(deadline.Token);
            }
            else
            {
                await host.CancelAsync();
                if (ending == "cancel-after-write") release.SetResult();
                try { await transfer.WaitAsync(deadline.Token); } catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
            }
            Assert.Equal(ending is "close-queue" or "cancel-after-write" ? packet.Length : 0, session.Sent);
            Assert.Equal(1, session.Snapshot().SendDiagnostics!.TlsWriteCount);
            Assert.Equal(0, pool.Outstanding);
            Assert.Equal(0, budget.UsedBytes);
        }
        finally
        {
            await host.CancelAsync();
            try { await transfer; }
            catch (OperationCanceledException) { }
            catch (IOException) when (ending == "write-failure") { }
            await registry.FinishAsync(session);
        }
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Fact]
    public async Task SessionReusesOneSlotForDifferentFrameLengthsAndClearsWrittenBytesBetweenUses()
    {
        var pool = new TrackingFramePool();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _, _) => { }, () => { },
            resourceAudit: null, framePool: pool);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        byte[] large = Enumerable.Repeat((byte)0x39, Group.Mtu).ToArray();
        byte[] small = [0x91, 0x8f];
        try
        {
            Assert.Equal(OutboundQueueResult.TooLarge, session.QueueOutbound(CstpFrameType.Data, new byte[Group.Mtu + 1]));
            Assert.Equal(0, session.OutboundCount);
            Assert.Equal(0, pool.Rents);
            // 满 MTU 数据、短 DPD 和下一份满 MTU 数据共用一块底层存储。
            foreach (var (type, payload) in new[] { (CstpFrameType.Data, large), (CstpFrameType.DpdResponse, small),
                         (CstpFrameType.Data, large) })
            {
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(type, payload));
                Assert.True(session.TryReadOutbound(out var frame));
                try { Assert.Equal(CstpCodec.Encode(type, payload), frame.Bytes.ToArray()); }
                finally { session.ReturnOutbound(frame); }
                Assert.Equal(1, pool.Rents);
                pool.AssertOnlySlotCleared(CstpCodec.HeaderSize + large.Length, CstpCodec.HeaderSize + Group.Mtu);
            }
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Fact]
    public async Task EmptyQueueWakesOneWriterAcrossConcurrentBurstsAndWhenClosed()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = deadline.Token;
        var pool = new TrackingFramePool();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _, _) => { }, () => { },
            resourceAudit: null, framePool: pool);
        var session = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _));
        const int rounds = 8, producers = 4, framesPerProducer = 3;
        try
        {
            for (int round = 0; round < rounds; round++)
            {
                // 实际隧道始终只有一个写者；先在空队列注册等待，再同时放行这一轮的生产者。
                var waiting = session.WaitForOutboundAsync(token).AsTask();
                Assert.False(waiting.IsCompleted);
                var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var pending = Enumerable.Range(0, producers).Select(async producer =>
                {
                    await start.Task;
                    for (int i = 0; i < framesPerProducer; i++)
                    {
                        byte[] payload = [(byte)round, (byte)(producer * framesPerProducer + i)];
                        Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, payload));
                    }
                }).ToArray();
                start.SetResult();
                await Task.WhenAll(pending).WaitAsync(token);
                Assert.True(await waiting.WaitAsync(token));

                var seen = new HashSet<byte>();
                while (session.TryReadOutbound(out var frame))
                {
                    try
                    {
                        Assert.Equal(2, frame.PayloadLength);
                        Assert.Equal((byte)round, frame.Bytes.Span[CstpCodec.HeaderSize]);
                        Assert.True(seen.Add(frame.Bytes.Span[CstpCodec.HeaderSize + 1]));
                    }
                    finally { session.ReturnOutbound(frame); }
                }
                Assert.Equal(Enumerable.Range(0, producers * framesPerProducer).Select(i => (byte)i), seen.Order());
                Assert.Equal(0, session.OutboundCount);
                Assert.Equal(producers * framesPerProducer, pool.Rents);
            }

            // 上一次等待先取消，生产者随后到达；读空后不能把残留通知当成下一帧。
            using var interrupted = new CancellationTokenSource();
            var abandoned = session.WaitForOutboundAsync(interrupted.Token).AsTask();
            await interrupted.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned.WaitAsync(token));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [0xff]));
            Assert.True(session.TryReadOutbound(out var last));
            session.ReturnOutbound(last);
            var waitingForClose = session.WaitForOutboundAsync(token).AsTask();
            Assert.False(waitingForClose.IsCompleted);
            session.CloseOutbound();
            Assert.False(await waitingForClose.WaitAsync(token));
            Assert.False(await session.WaitForOutboundAsync(token));
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(producers * framesPerProducer, pool.Rents);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    private sealed class FrameWriteStream(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> write) : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> bytes, CancellationToken token = default) => write(bytes, token);
    }

    private sealed class TrackingFramePool : ArrayPool<byte>
    {
        internal const int ExtraBytes = 31;
        private readonly ConcurrentDictionary<byte[], int> leased = new();
        private int rents, invalidReturns;
        internal int Outstanding => leased.Count;
        internal int Rents => Volatile.Read(ref rents);
        internal int InvalidReturns => Volatile.Read(ref invalidReturns);

        internal void AssertOnlySlotCleared(int usedLength, int requestedLength)
        {
            var slot = Assert.Single(leased);
            Assert.Equal(requestedLength, slot.Value);
            Assert.False(slot.Key.AsSpan(0, usedLength).ContainsAnyExcept((byte)0));
        }

        public override byte[] Rent(int minimumLength)
        {
            byte[] buffer = new byte[minimumLength + ExtraBytes];
            Array.Fill(buffer, (byte)0xaa);
            leased.TryAdd(buffer, minimumLength);
            Interlocked.Increment(ref rents);
            return buffer;
        }

        public override void Return(byte[] array, bool clearArray = false)
        {
            // 未写过的尾部允许仍是租出时的脏字节，其他内容必须已清零；同一租约只能归还一次。
            if (!leased.TryRemove(array, out _) || (!clearArray && array.AsSpan().ContainsAnyExcept((byte)0, (byte)0xaa)))
                Interlocked.Increment(ref invalidReturns);
            Array.Fill(array, (byte)0xdd);
        }
    }
}
