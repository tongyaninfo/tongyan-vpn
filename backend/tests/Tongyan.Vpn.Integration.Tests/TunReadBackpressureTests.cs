using System.Diagnostics;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Theory]
    [InlineData(15, false)]
    [InlineData(16, true)]
    public async Task TunReadBackpressureWakesAtDataLowWatermarkAndPreservesFrameOrder(int taken, bool drained)
    {
        long now = Stopwatch.Frequency;
        var pressure = new TunReadBackpressure(() => now);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var connection = registry.Start(User, "synthetic", out _)!;
        try
        {
            Assert.Equal(OutboundQueueResult.Accepted, connection.QueueOutbound(CstpFrameType.DpdResponse, []));
            byte[] payload = [0];
            for (int i = 1; i <= 112; i++)
            {
                payload[0] = (byte)i;
                Assert.Equal(OutboundQueueResult.Accepted, connection.QueueOutbound(CstpFrameType.Data, payload,
                    true, null, pressure, out var pending));
                if (i == 112) Assert.Same(pressure, pending);
                else Assert.Null(pending);
            }
            Assert.Equal(OutboundQueueResult.Accepted, connection.QueueOutbound(CstpFrameType.KeepAlive, []));
            Assert.True(connection.TryReadOutbound(out var first));
            Assert.Equal(CstpFrameType.DpdResponse, first.Type);
            connection.ReturnOutbound(first);
            for (int i = 1; i <= taken; i++)
            {
                Assert.True(connection.TryReadOutbound(out var frame));
                Assert.Equal(i, frame.Bytes.Span[CstpCodec.HeaderSize]);
                connection.ReturnOutbound(frame);
            }
            now += Stopwatch.Frequency / 10_000;
            // 未排到低水位时取消应成功；已经排空时先到的通知仍然有效。
            connection.CancelTunReadBackpressure();
            pressure.Wait();
            var result = pressure.Snapshot(true, true);
            Assert.Equal(drained ? 1 : 0, result.DrainedCount);
            Assert.Equal(drained ? 0 : 1, result.CancelledCount);
            Assert.Equal(0, result.TimeoutCount);
            Assert.False(result.Waiting);
            Assert.Equal(1, result.WaitCount);
            Assert.InRange(result.TotalWaitUs, 99, 101);
        }
        finally { await registry.FinishAsync(connection); }
    }

    [Fact]
    public void TunReadBackpressureRearmsAfterTimeoutAndChargesBudgetOncePerAcceptedCandidate()
    {
        long ms = Stopwatch.Frequency / 1000, now = 100 * ms;
        var pressure = new TunReadBackpressure(() => now);
        Assert.True(pressure.TryBegin());
        now += 2 * ms;
        pressure.Wait();
        now += 17 * ms;
        Assert.False(pressure.TryBegin());
        now += ms;
        Assert.True(pressure.TryBegin());
        pressure.Cancel();
        pressure.Wait();
        var sample = pressure.Snapshot(true, true);
        Assert.Equal(2, sample.WaitCount);
        Assert.Equal(1, sample.TimeoutCount);
        Assert.Equal(1, sample.CancelledCount);
        Assert.Equal(1, sample.BudgetSkippedCount);
        Assert.InRange(sample.MaxWaitUs, 1999, 2001);
    }

    [Fact]
    public async Task TimedOutTunReadBackpressureOnOldOwnerCannotSignalReplacementSession()
    {
        long ms = Stopwatch.Frequency / 1000, now = 100 * ms, id = 0;
        var pressure = new TunReadBackpressure(() => now);
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var old = registry.Start(User, "first", out _)!;
        var next = registry.Start(User, "next", out _)!;
        void Fill(TunnelConnection connection)
        {
            for (int i = 1; i <= 112; i++)
                Assert.Equal(OutboundQueueResult.Accepted, connection.QueueOutbound(CstpFrameType.Data, [],
                    true, null, pressure, out _));
        }
        try
        {
            Fill(old);
            now += 2 * ms;
            pressure.Wait();
            old.CancelTunReadBackpressure();
            now += 20 * ms;
            Fill(next);
            for (int i = 0; i < 16; i++)
            {
                Assert.True(old.TryReadOutbound(out var frame));
                old.ReturnOutbound(frame);
            }
            next.CancelTunReadBackpressure();
            pressure.Wait();
            var sample = pressure.Snapshot(true, true);
            Assert.Equal(2, sample.WaitCount);
            Assert.Equal(1, sample.TimeoutCount);
            Assert.Equal(1, sample.CancelledCount);
            Assert.Equal(0, sample.DrainedCount);
        }
        finally { await registry.FinishAsync(old); await registry.FinishAsync(next); }
    }

    [Fact]
    public async Task TunReadBackpressureTimesOutAndKeepsTheExistingQueueAndBufferLimits()
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var session = registry.Start(User, "synthetic", out _, waitForConnect: true)!;
        registry.ConfirmConnected(session, tunReadBackpressureEligible: true);
        registry.SetTunReadBackpressure(true);
        try
        {
            var packet = Packet("10.9.5.4", session.Info.Address);
            for (int i = 0; i < 160; i++) registry.RouteToClient(packet);
            var sample = registry.TunReadBackpressureSnapshot();
            var diagnostics = session.Snapshot().SendDiagnostics!;
            Assert.True(sample.Applied);
            Assert.False(sample.Waiting);
            Assert.True(sample.WaitCount > 0);
            Assert.Equal(sample.WaitCount, sample.TimeoutCount);
            Assert.Equal(0, sample.CancelledCount + sample.DrainedCount);
            Assert.Equal(128, diagnostics.DataQueueDepth);
            Assert.Equal(32, diagnostics.DataQueueFullCount);
            Assert.Equal(0, diagnostics.DataBudgetRejectedCount + diagnostics.TunQueueWaitCount);
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.DpdResponse, []));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.KeepAlive, []));
        }
        finally { await registry.FinishAsync(session); }
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("capacity")]
    [InlineData("legacy-wait")]
    [InlineData("second-session")]
    [InlineData("disconnect")]
    [InlineData("stopping")]
    public async Task TunReadBackpressureCancelsImmediatelyWhenEligibilityChanges(string reason)
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var session = registry.Start(User, "synthetic", out _, waitForConnect: true)!;
        registry.ConfirmConnected(session, tunReadBackpressureEligible: true);
        registry.SetTunReadBackpressure(true);
        TunnelConnection? second = null;
        var packet = Packet("10.9.5.4", session.Info.Address);
        try
        {
            Assert.True(registry.TunReadBackpressureSnapshot().Applied);
            for (int i = 0; i < 111; i++) registry.RouteToClient(packet);
            Assert.Null(registry.TryRouteTunPacket(packet, out _, out _, out var pause));
            Assert.NotNull(pause);
            Assert.True(registry.TunReadBackpressureSnapshot().Waiting);
            switch (reason)
            {
                case "disabled": registry.SetTunReadBackpressure(false); break;
                case "capacity": registry.SetSendQueueCapacity(256); break;
                case "legacy-wait": registry.SetSingleTunQueueWait(true); break;
                case "second-session": second = registry.Start(User, "another", out _)!; break;
                case "disconnect": await registry.FinishAsync(session); break;
                case "stopping": registry.CancelPendingTunWait(); break;
            }
            pause.Wait();
            var ended = registry.TunReadBackpressureSnapshot();
            Assert.False(ended.Applied);
            Assert.False(ended.Waiting);
            Assert.Equal(1, ended.WaitCount);
            Assert.Equal(1, ended.CancelledCount);
            Assert.Equal(0, ended.TimeoutCount);
            if (second != null)
            {
                await registry.FinishAsync(second);
                Assert.True(registry.TunReadBackpressureSnapshot().Applied);
            }
        }
        finally
        {
            if (second != null) await registry.FinishAsync(second);
            await registry.FinishAsync(session);
        }
    }

    [Theory]
    [InlineData(32, true)]
    [InlineData(256, true)]
    [InlineData(128, false)]
    public async Task TunReadBackpressureRequiresBaselineCapacityAndExplicitTlsEligibility(int capacity, bool tls)
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: capacity);
        var session = registry.Start(User, "synthetic", out _, waitForConnect: true)!;
        try
        {
            registry.SetTunReadBackpressure(true);
            registry.ConfirmConnected(session, tunReadBackpressureEligible: tls);
            var sample = registry.TunReadBackpressureSnapshot();
            Assert.True(sample.Enabled);
            Assert.False(sample.Applied);
            var packet = Packet("10.9.5.4", session.Info.Address);
            for (int i = 0; i < capacity + 1; i++) registry.RouteToClient(packet);
            Assert.Equal(0, registry.TunReadBackpressureSnapshot().WaitCount);
            Assert.Equal(1, session.Snapshot().SendDiagnostics!.DataQueueFullCount);
        }
        finally { await registry.FinishAsync(session); }
    }
}
