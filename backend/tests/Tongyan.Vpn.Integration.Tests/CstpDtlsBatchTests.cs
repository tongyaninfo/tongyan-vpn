using System.IO.Pipelines;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    private delegate void BatchResponder(ReadOnlySpan<ReadOnlyMemory<byte>> payloads, Span<DtlsSendResult> results);

    private sealed class TrialBatchPath(BatchResponder batch, Action<byte>? single = null,
        bool enabled = true) : IDtlsTrialBatchDataPath
    {
        public bool CanBatch => enabled;
        public void SendBatch(ReadOnlySpan<ReadOnlyMemory<byte>> payloads, Span<DtlsSendResult> results) => batch(payloads, results);
        public DtlsSendResult TrySendData(ReadOnlySpan<byte> payload) { single?.Invoke(payload[0]); return DtlsSendResult.Sent; }
        public void ObserveTlsData() { }
    }

    [Fact]
    public async Task FourDatagramWriterPreservesFifoControlFramesAndUnsentTlsSuffix()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = timeout.Token;
        var pool = new TrackingFramePool();
        var budget = new SendBufferBudget(64 * 1024);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { },
            framePool: pool, sendBufferBudget: budget);
        var session = registry.Start(User, "local", out _)!;
        var events = new List<string>();
        void Submit(ReadOnlySpan<ReadOnlyMemory<byte>> frames, Span<DtlsSendResult> results)
        {
            var ids = frames.ToArray().Select(f => f.Span[0]).ToArray();
            events.Add("batch-" + string.Join('-', ids));
            Assert.All(results.ToArray(), r => Assert.Equal(DtlsSendResult.UseTls, r));
            results[0] = DtlsSendResult.Sent;
            results[1] = ids[0] == 1 ? DtlsSendResult.Dropped : DtlsSendResult.Sent;
        }
        var dtls = new TrialBatchPath(Submit, n => events.Add("single-" + n));
        using var device = new MemoryDevice();
        var pipe = new Pipe();
        using var reader = pipe.Reader.AsStream();
        using var input = pipe.Writer.AsStream();
        using var writer = new FrameWriteStream((frame, _) =>
        {
            byte id = frame.Span[CstpCodec.HeaderSize];
            var type = id >= 8 ? CstpFrameType.DpdResponse : CstpFrameType.Data;
            byte[] expected = Enumerable.Repeat(id, id).ToArray();
            Assert.Equal(CstpCodec.Encode(type, expected), frame.ToArray());
            events.Add((type == CstpFrameType.Data ? "tls-" : "control-") + id);
            return ValueTask.CompletedTask;
        });
        // 队列按实际 FIFO 夹入两个控制帧；第三组只有一帧，不能为凑批推迟。
        foreach (byte id in new byte[] { 1, 2, 3, 4, 8, 5, 6, 9, 7 })
        {
            var type = id >= 8 ? CstpFrameType.DpdResponse : CstpFrameType.Data;
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(type, Enumerable.Repeat(id, id).ToArray()));
        }
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, token, dtls: dtls);
        try
        {
            await input.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transfer.WaitAsync(token);
            Assert.Equal(new[] { "batch-1-2-3-4", "tls-3", "tls-4", "control-8", "batch-5-6", "control-9", "single-7" }, events);
            Assert.Equal(1 + 3 + 4 + 5 + 6 + 7, session.Sent);
            Assert.Equal(1, session.Dropped);
            Assert.Equal(4, session.Snapshot().SendDiagnostics!.TlsWriteCount);
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DisabledOrBudgetLimitedBatchUsesExistingSingleDatagramWriter(bool enabled)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = timeout.Token;
        var pool = new TrackingFramePool();
        int queueBytes = 2 * (Group.Mtu + CstpCodec.HeaderSize + TrackingFramePool.ExtraBytes);
        var budget = new SendBufferBudget(enabled ? queueBytes : 128 * 1024);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { },
            framePool: pool, sendBufferBudget: budget);
        var session = registry.Start(User, "local", out _)!;
        var ids = new List<byte>();
        var dtls = new TrialBatchPath((_, _) => throw new InvalidOperationException("Unexpected batch."), ids.Add, enabled);
        using var device = new MemoryDevice();
        var pipe = new Pipe();
        using var reader = pipe.Reader.AsStream();
        using var input = pipe.Writer.AsStream();
        using var writer = new MemoryStream();
        Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [1]));
        Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [2]));
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, token, dtls: dtls);
        try
        {
            await input.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, []), token);
            await transfer.WaitAsync(token);
            Assert.Equal(new byte[] { 1, 2 }, ids);
            Assert.Equal(0L, writer.Length);
            Assert.Equal(2, pool.Rents);
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }

    [Theory]
    [InlineData("native")]
    [InlineData("tls")]
    [InlineData("cancel")]
    public async Task BatchExceptionsAndCancellationAccountConfirmedPacketsAndClearEveryLease(string failure)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        var pool = new TrackingFramePool();
        var budget = new SendBufferBudget(64 * 1024);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { },
            framePool: pool, sendBufferBudget: budget);
        var session = registry.Start(User, "local", out _)!;
        int fallbackWrites = 0;
        var dtls = new TrialBatchPath((frames, results) =>
        {
            Assert.Equal(4, frames.Length);
            results[0] = DtlsSendResult.Sent;
            if (failure == "native") throw new IOException("Native transport failed after committing the first datagram.");
            if (failure == "cancel") stop.Cancel();
        });
        using var device = new MemoryDevice();
        var pipe = new Pipe();
        using var reader = pipe.Reader.AsStream();
        using var input = pipe.Writer.AsStream();
        using var writer = new FrameWriteStream((bytes, _) =>
        {
            fallbackWrites++;
            if (fallbackWrites == 2) throw new IOException("TLS failed at the third original packet.");
            return ValueTask.CompletedTask;
        });
        for (byte i = 1; i <= 5; i++)
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [i]));
        var transfer = CstpTransfer.RunAsync(reader, writer, device, session, registry, stop.Token, dtls: dtls);
        try
        {
            if (failure == "cancel") await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transfer.WaitAsync(timeout.Token));
            else await Assert.ThrowsAsync<IOException>(() => transfer.WaitAsync(timeout.Token));
            Assert.Equal(failure == "tls" ? 2 : 1, session.Sent);
            Assert.Equal(failure == "tls" ? 2 : 0, fallbackWrites);
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(0, budget.UsedBytes);
        Assert.Equal(0, pool.Outstanding);
        Assert.Equal(0, pool.InvalidReturns);
    }
}
