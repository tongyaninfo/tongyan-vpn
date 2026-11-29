using System.Diagnostics;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public void TunWaitBudgetAccountsForActualElapsedTimeAcrossWindows()
    {
        long ms = Stopwatch.Frequency / 1000;
        var wait = new SingleTunQueueWait();
        Assert.True(wait.TryStart(21 * ms));
        wait.Finish(21 * ms + ms / 2);
        Assert.True(wait.TryStart(22 * ms));
        wait.Finish(23 * ms);
        Assert.False(wait.TryStart(39 * ms));
        Assert.True(wait.TryStart(40 * ms));
        wait.Finish(61 * ms + ms / 2);
        Assert.False(wait.TryStart(62 * ms));
        Assert.True(wait.TryStart(80 * ms));
        wait.Finish(80 * ms);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SingletonRetriesTheSamePacketInOrderAndCountsItOnce(bool signalledInTime)
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, waitOnSingleTunQueue: true);
        var session = registry.Start(User, "synthetic", out _)!;
        byte[] packet = Packet("10.9.5.4", session.Info.Address);
        try
        {
            for (int i = 0; i < 32; i++)
            {
                packet[1] = (byte)i;
                registry.RouteToClient(packet);
            }
            packet[1] = 32;
            Assert.Same(session, registry.TryRouteTunPacket(packet, out var src, out var dst));
            try
            {
                Assert.True(session.TryReadOutbound(out var first));
                try { Assert.Equal(0, first.Bytes.Span[CstpCodec.HeaderSize + 1]); }
                finally { session.ReturnOutbound(first); }
            }
            finally { registry.FinishTunPacket(session, src, dst, packet, signalledInTime); }
            for (int i = 1; i <= 32; i++)
            {
                Assert.True(session.TryReadOutbound(out var frame));
                Assert.Equal(i, frame.Bytes.Span[CstpCodec.HeaderSize + 1]);
                session.ReturnOutbound(frame);
            }
            var d = session.Snapshot().SendDiagnostics!;
            Assert.Equal(33, d.DataEnqueueAttempts);
            Assert.Equal(0, d.DataQueueFullCount);
            Assert.Equal(1, d.TunQueueFirstFullCount);
            Assert.Equal(1, d.TunQueueWaitCount);
            Assert.Equal(1, d.TunQueueWaitRecoveredCount);
            Assert.Equal(signalledInTime ? 0 : 1, d.TunQueueWaitTimeoutCount);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public async Task OtherSessionsAndControlFramesRemainIndependentOfOnePendingPacket()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { }, waitOnSingleTunQueue: true);
        var a = registry.Start(User, "synthetic-a", out _)!;
        byte[] packet = Packet("10.9.5.4", a.Info.Address);
        for (int i = 0; i < 32; i++) registry.RouteToClient(packet);
        var pending = registry.TryRouteTunPacket(packet, out var src, out var dst);
        Assert.Same(a, pending);
        var b = registry.Start(User, "synthetic-b", out _)!;
        try
        {
            try { Assert.Equal(OutboundQueueResult.Accepted, a.QueueOutbound(CstpFrameType.DpdResponse, [])); }
            finally { registry.FinishTunPacket(a, src, dst, packet, signalled: true); }
            registry.RouteToClient(packet);
            registry.RouteToClient(Packet("10.9.5.4", b.Info.Address));
            Assert.Equal(1, b.OutboundCount);
            var d = a.Snapshot().SendDiagnostics!;
            Assert.Equal(34, d.DataEnqueueAttempts);
            Assert.Equal(2, d.DataQueueFullCount);
            Assert.Equal(2, d.TunQueueFirstFullCount);
            Assert.Equal(1, d.TunQueueWaitCount);
            Assert.Equal(0, d.TunQueueWaitTimeoutCount);
        }
        finally { await registry.FinishAsync(b); await registry.FinishAsync(a); }
    }

    [Fact]
    public async Task ClosedTunnelSettlesAbortedPacketBeforeRecordingDisconnect()
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, waitOnSingleTunQueue: true);
        var session = registry.Start(User, "synthetic", out _)!;
        byte[] packet = Packet("10.9.5.4", session.Info.Address);
        for (int i = 0; i < 32; i++) registry.RouteToClient(packet);
        Assert.Same(session, registry.TryRouteTunPacket(packet, out var src, out var dst));
        Task closing = registry.FinishAsync(session);
        Assert.False(closing.IsCompleted);
        registry.FinishTunPacket(session, src, dst, packet, signalled: false);
        await closing.WaitAsync(TimeSpan.FromSeconds(3));
        var d = Assert.Single(registry.RecentDiagnostics.Read()).SendDiagnostics;
        Assert.Equal(33, d.DataEnqueueAttempts);
        Assert.Equal(0, d.DataQueueFullCount);
        Assert.Equal(1, d.TunQueueWaitAbortedCount);
        Assert.Equal(0, d.TunQueueWaitTimeoutCount);
    }

    [Fact]
    public async Task EnabledSlowReaderTimesOutOnceAndDisabledOrStoppingDataPlaneDoesNotWait()
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        var session = registry.Start(User, "synthetic", out _)!;
        byte[] packet = Packet("10.9.5.4", session.Info.Address);
        try
        {
            for (int i = 0; i < 33; i++) registry.RouteToClient(packet);
            registry.SetSingleTunQueueWait(true);
            registry.RouteToClient(packet);
            registry.SetSingleTunQueueWait(false);
            registry.RouteToClient(packet);
            registry.CancelPendingTunWait();
            registry.SetSingleTunQueueWait(true);
            registry.RouteToClient(packet);
            var d = session.Snapshot().SendDiagnostics!;
            Assert.Equal(36, d.DataEnqueueAttempts);
            Assert.Equal(4, d.DataQueueFullCount);
            Assert.Equal(1, d.TunQueueWaitCount);
            Assert.Equal(1, d.TunQueueWaitTimeoutCount);
        }
        finally { await registry.FinishAsync(session); }
    }
}
