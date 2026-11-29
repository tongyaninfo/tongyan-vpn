using System.Diagnostics;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class TlsWriterProbeTests
{
    [Fact]
    public async Task ContinuousFullQueueIsOneEpisodeUntilADataSlotReopens()
    {
        var registry = Registry();
        var session = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "source", out _));
        var probe = new TlsWriterProbe();
        session.WriterProbe = probe;
        try
        {
            var wake = session.WaitForOutboundAsync(CancellationToken.None);
            for (int i = 0; i < 32; i++)
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [1], true));
            Assert.True(await wake);
            for (int i = 0; i < 7; i++)
                Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [1], true));
            Assert.True(session.TryReadOutbound(out var frame));
            session.ReturnOutbound(frame);
            probe.SetWriterPhase(TlsWriterProbe.WriterStage.SslWrite);
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [2], true));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [2], true));
            probe.SetWriterPhase(TlsWriterProbe.WriterStage.SocketSubmit);
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [2], true));
            Assert.True(session.TryReadOutbound(out frame));
            session.ReturnOutbound(frame);
            var result = probe.Snapshot();
            Assert.Equal(1, result.FullWakePending);
            Assert.Equal(1, result.FullSslWrite);
            Assert.Equal(0, result.FullSocketSubmit);
            Assert.Equal(1, result.WakeToDequeue.Count);
            Assert.Equal(2, result.FullToDequeue.Count);
            Assert.Equal(2, result.FullByTunPacket[0]);
            Assert.Equal(new long[] { 0, 7, 1, 1 }, result.FullAttemptsByStage);
            Assert.Equal(1, result.FillToFull.Count);
            Assert.Equal(8, result.CompletedFillEnqueued);
            Assert.Equal(0, result.CompletedFillDequeued);
            Assert.Equal(9, session.Snapshot().SendDiagnostics!.TunQueueFirstFullCount);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public void FilledWindowCountsNetGrowthAndDiscardsPartialWindowsAfterDrainOrResize()
    {
        var probe = new TlsWriterProbe();
        probe.DataEnqueued(24, 32);
        probe.Dequeued(true, true, 23, 32);
        probe.DataEnqueued(24, 32);
        probe.CapacityChanged();
        probe.FirstFull(true);
        Assert.Equal(0, probe.Snapshot().FillToFull.Count);

        probe.DataEnqueued(48, 64);
        probe.DataEnqueued(49, 64);
        probe.Dequeued(true, false, 49, 64); // 控制帧不计入数据帧排空速度。
        probe.Dequeued(true, true, 48, 64);
        for (int depth = 49; depth <= 64; depth++) probe.DataEnqueued(depth, 64);
        probe.FirstFull(false);
        Assert.Equal(0, probe.Snapshot().FillToFull.Count);
        probe.FirstFull(true);
        var snapshot = probe.Snapshot();
        Assert.Equal(1, snapshot.FillToFull.Count);
        Assert.Equal(17, snapshot.CompletedFillEnqueued);
        Assert.Equal(1, snapshot.CompletedFillDequeued);
    }

    [Fact]
    public async Task TunBatchUsesActualReadCountAndPositionOfFirstFullAttempt()
    {
        var registry = Registry();
        var session = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "source", out _));
        var probe = new TlsWriterProbe();
        session.WriterProbe = probe;
        try
        {
            for (int i = 0; i < 28; i++) session.QueueOutbound(CstpFrameType.Data, [1]);
            using var stop = new CancellationTokenSource();
            int delivered = 0;
            DaemonHost.RunTunnelReader(16, (_, _) => 1, packet =>
            {
                session.QueueOutbound(CstpFrameType.Data, packet, true);
                if (++delivered == 8) stop.Cancel();
            }, () => Assert.Fail("Unexpected read error"), stop.Token);
            var result = probe.Snapshot();
            Assert.Equal(1, result.TunBatchSizes.Sum());
            Assert.Equal(1, result.TunBatchSizes[8]);
            Assert.Equal(1, result.FullByTunPacket.Sum());
            Assert.Equal(1, result.FullByTunPacket[5]);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public async Task WriterContextFollowsThisSessionsCurrentLease()
    {
        var registry = Registry();
        var session = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "source", out _));
        var first = new TlsWriterProbe();
        var second = new TlsWriterProbe();
        try
        {
            using (TlsWriterProbe.EnterWriterContext(session))
            {
                Assert.Null(TlsWriterProbe.CurrentWriter);
                session.WriterProbe = first;
                await Task.Yield();
                Assert.Same(first, TlsWriterProbe.CurrentWriter);
                session.WriterProbe = second;
                Assert.Same(second, TlsWriterProbe.CurrentWriter);
                session.WriterProbe = null;
                Assert.Null(TlsWriterProbe.CurrentWriter);
                session.WriterProbe = second;
            }
            Assert.Null(TlsWriterProbe.CurrentWriter);
        }
        finally { await registry.FinishAsync(session); }
        Assert.Null(session.WriterProbe);
    }

    [Fact]
    public void TimingBucketsHaveAnExplicitOverflowAndSnapshotOwnsCopiedCounters()
    {
        var probe = new TlsWriterProbe();
        probe.RecordSslWrite(0);
        probe.RecordWireWrite(TlsWriterProbe.WireWriteKind.DuringBatch, Stopwatch.Frequency);
        var snapshot = probe.Snapshot();
        Assert.Equal(1, snapshot.SslWrite.Buckets[0]);
        Assert.Equal(1, snapshot.WireDuringBatch.Buckets[^1]);
        Assert.Equal(snapshot.LatencyBoundsUs.Length + 1, snapshot.WireDuringBatch.Buckets.Length);
        Assert.Equal(1_000_000d, snapshot.WireDuringBatch.MaxUs, precision: 4);
        Assert.Equal(0, snapshot.WireDirect.Count);
        Assert.Equal(0, snapshot.WireBatchEnd.Count);
        probe.RecordSslWrite(0);
        Assert.Equal(1, snapshot.SslWrite.Buckets[0]);
        Assert.Equal(2, probe.Snapshot().SslWrite.Count);
    }

    private static TunnelRegistry Registry() => new(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
}
