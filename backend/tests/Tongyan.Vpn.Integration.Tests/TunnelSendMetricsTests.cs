using System.Diagnostics;
using System.Text.Json;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class TunnelSendMetricsTests
{
    [Theory]
    [InlineData(null, 0)]
    [InlineData("0", 0)]
    [InlineData("1000", 1000)]
    public void SingleQueueWaitAcceptsOnlyConfiguredDurations(string? input, int expected)
        => Assert.Equal(expected, SendQueueOptions.ParseSingleQueueWait(input));

    [Fact]
    public void InvalidSingleQueueWaitHasASafeConfigurationError()
    {
        foreach (string input in new[] { "", "1", "-1", "2000", " 1000", "invalid-test-value" })
        {
            var error = Assert.Throws<InvalidSingleQueueWaitConfigurationException>(() => SendQueueOptions.ParseSingleQueueWait(input));
            Assert.Equal("TONGYAN_VPN_SINGLE_QUEUE_WAIT_US must be 0 or 1000 microseconds.", error.Message);
        }
    }

    [Fact]
    public void TunQueueWaitDiagnosticsPreserveFinalDataAttemptDenominator()
    {
        var metrics = new TunnelSendMetrics();
        metrics.TunQueueFirstFull();
        metrics.TunWaitCompleted(recovered: true, timedOut: false, Stopwatch.Frequency / 1000);
        metrics.QueueEnqueued(CstpFrameType.Data, 1, 1);
        metrics.TunQueueFirstFull();
        metrics.TunWaitCompleted(recovered: false, timedOut: true, Stopwatch.Frequency / 1000);
        metrics.QueueFull(CstpFrameType.Data);
        metrics.TunQueueFirstFull();
        metrics.TunWaitBudgetSkipped();
        metrics.QueueFull(CstpFrameType.Data);
        metrics.TunQueueFirstFull();
        metrics.TunWaitCompleted(recovered: false, timedOut: false, elapsedTicks: 0);
        metrics.TunWaitAborted();
        var snapshot = metrics.Snapshot(0, 0, 32);
        Assert.Equal(4, snapshot.TunQueueFirstFullCount);
        Assert.Equal(3, snapshot.TunQueueWaitCount);
        Assert.Equal(1, snapshot.TunQueueWaitRecoveredCount);
        Assert.Equal(1, snapshot.TunQueueWaitTimeoutCount);
        Assert.Equal(1, snapshot.TunQueueWaitBudgetSkippedCount);
        Assert.Equal(1, snapshot.TunQueueWaitAbortedCount);
        Assert.Equal(2.0, snapshot.TunQueueWaitTotalMs!.Value, precision: 3);
        Assert.Equal(2, snapshot.DataQueueFullCount);
        Assert.Equal(4, snapshot.DataEnqueueAttempts);
    }

    [Fact]
    public void FullAndBudgetRejectionsHaveSeparateDataAndControlDenominators()
    {
        var metrics = new TunnelSendMetrics();
        metrics.QueueEnqueued(CstpFrameType.Data, 1, 1);
        metrics.QueueEnqueued(CstpFrameType.DpdResponse, 2, 1);
        metrics.QueueFull(CstpFrameType.Data);
        metrics.QueueFull(CstpFrameType.Data);
        metrics.QueueFull(CstpFrameType.DpdRequest);
        metrics.QueueBudgetRejected(CstpFrameType.Data);
        metrics.QueueBudgetRejected(CstpFrameType.KeepAlive);
        var result = metrics.Snapshot(1, 0, 128);
        Assert.Equal(1, result.QueueDepth);
        Assert.Equal(2, result.QueuePeak);
        Assert.Equal(128, result.DataQueueCapacity);
        Assert.Equal(0, result.DataQueueDepth);
        Assert.Equal(1, result.DataQueuePeak);
        Assert.Equal(4, result.DataEnqueueAttempts);
        Assert.Equal(2, result.DataQueueFullCount);
        Assert.Equal(1, result.DataBudgetRejectedCount);
        Assert.Equal(3, result.ControlEnqueueAttempts);
        Assert.Equal(1, result.ControlQueueFullCount);
        Assert.Equal(1, result.ControlBudgetRejectedCount);
        Assert.Equal(3, result.QueueFullCount);
        Assert.Equal(0, result.DataQueueResidenceSamples);
        Assert.Null(result.DataQueueResidenceP99Ms);
    }

    [Fact]
    public void OnlyDequeuedDataSamplesEnterBoundedLifetimePercentile()
    {
        var clock = new SampleClock();
        var metrics = new TunnelSendMetrics(clock);
        void Block(TimeSpan duration, bool dequeue)
        {
            // 一个分组内所有 DATA 的实际时延相同，随机抽取哪个位置不影响百分位的确定性。
            int selected = 0;
            for (int i = 0; i < 64; i++)
            {
                Assert.Equal(-1, metrics.SampleEnqueueTimestamp(CstpFrameType.DpdRequest));
                long start = metrics.SampleEnqueueTimestamp(CstpFrameType.Data);
                metrics.QueueEnqueued(CstpFrameType.Data, 1, 1);
                var frame = new OutboundFrame(Array.Empty<byte>(), CstpFrameType.Data, 0, start);
                if (start >= 0) selected++;
                clock.Ticks += duration.Ticks;
                if (dequeue) metrics.QueueDequeued(frame);
            }
            Assert.Equal(1, selected);
        }

        Block(TimeSpan.FromSeconds(30), dequeue: false);
        var empty = metrics.Snapshot(0, 0, 32);
        Assert.Equal(0, empty.DataQueueResidenceSamples);
        Assert.Null(empty.DataQueueResidenceP99Ms);
        for (int i = 0; i < 98; i++) Block(TimeSpan.FromMilliseconds(2), true);
        Block(TimeSpan.FromMilliseconds(4.1), true);
        Block(TimeSpan.FromSeconds(20), true);
        var result = metrics.Snapshot(0, 0, 32);
        Assert.Equal(100, result.DataQueueResidenceSamples);
        Assert.Equal(6, result.DataQueueResidenceP99Ms);
        Block(TimeSpan.FromSeconds(20), true);
        Assert.Equal(20000, metrics.Snapshot(0, 0, 32).DataQueueResidenceP99Ms);
    }

    [Fact]
    public void EarlierDaemonDiagnosticsKeepUnknownCountersDistinctFromZero()
    {
        const string json = """{"queueDepth":1,"queuePeak":32,"queueFullCount":3,"tlsWriteCount":41,"tlsWriteAverageMs":0.1,"tlsWriteMaxMs":1}""";
        var result = JsonSerializer.Deserialize<TunnelSendDiagnostics>(json, JsonSerializerOptions.Web)!;
        Assert.Equal(3, result.QueueFullCount);
        Assert.Null(result.DataQueueCapacity);
        Assert.Null(result.DataEnqueueAttempts);
        Assert.Null(result.ControlBudgetRejectedCount);
        Assert.Null(result.DataQueueResidenceSamples);
        Assert.Null(result.DataQueueResidenceP99Ms);
        Assert.Null(result.TunQueueFirstFullCount);
        Assert.Null(result.TunQueueWaitCount);
        Assert.Null(result.TunQueueWaitRecoveredCount);
        Assert.Null(result.TunQueueWaitTimeoutCount);
        Assert.Null(result.TunQueueWaitAbortedCount);
        Assert.Null(result.TunQueueWaitBudgetSkippedCount);
        Assert.Null(result.TunQueueWaitTotalMs);
    }

    [Fact]
    public async Task IdleAndBackloggedDequeuePathsBothPublishResidenceSamples()
    {
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        var group = new GroupInfo("10", "staff", "10.50.0.0/29", [], [], ["192.0.2.0/24"], 30, false, 1400, true, 1);
        var session = Assert.IsType<TunnelConnection>(registry.Start(new("11", "tester", group), "192.0.2.1", out _));
        try
        {
            // 前 64 帧均在空队列上单独取出，持有第 64 帧时再制造积压，后 64 帧全部经连续出队路径。
            OutboundFrame frame = default;
            for (int i = 0; i < 64; i++)
            {
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [1]));
                Assert.True(session.TryReadOutbound(out frame));
                if (i < 63) session.ReturnOutbound(frame);
            }
            for (int i = 0; i < 64; i++)
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [2]));
            while (session.ReturnOutboundAndTryReadNext(frame, -1, default, out var next)) frame = next;
            var result = session.Snapshot().SendDiagnostics!;
            Assert.Equal(128, result.DataQueueCapacity);
            Assert.Equal(128, result.DataEnqueueAttempts);
            Assert.Equal(64, result.DataQueuePeak);
            Assert.Equal(0, result.DataQueueDepth);
            Assert.Equal(2, result.DataQueueResidenceSamples);
            Assert.NotNull(result.DataQueueResidenceP99Ms);
        }
        finally { await registry.FinishAsync(session); }
    }

    [Fact]
    public async Task LiveQueueShrinkDrainsInOrderAndReservesControlSlots()
    {
        var budget = new SendBufferBudget(1024 * 1024);
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { },
            sendQueueFrames: 128, sendBufferBudget: budget);
        var session = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.1", out _));
        try
        {
            Assert.Equal(128, session.Snapshot().SendDiagnostics!.DataQueueCapacity);
            registry.SetSendQueueCapacity(256);
            Assert.Equal(0, budget.UsedBytes);
            for (int i = 0; i < 256; i++)
                Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [(byte)i]));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [0]));
            long rented = budget.UsedBytes;
            registry.SetSendQueueCapacity(128);
            var shrinking = session.Snapshot().SendDiagnostics!;
            Assert.Equal(128, shrinking.DataQueueCapacity);
            Assert.Equal(256, shrinking.DataQueueDepth);
            Assert.Equal(rented, budget.UsedBytes);
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.Data, [0]));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.DpdRequest, []));
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.DpdResponse, []));
            Assert.Equal(OutboundQueueResult.Full, session.QueueOutbound(CstpFrameType.KeepAlive, []));

            // 缩容不丢已有包；降到新上限以下后，可以在原控制帧之后继续接收 DATA。
            for (int i = 0; i < 129; i++) ReadFrame(CstpFrameType.Data, (byte)i);
            Assert.Equal(OutboundQueueResult.Accepted, session.QueueOutbound(CstpFrameType.Data, [77]));
            for (int i = 129; i < 256; i++) ReadFrame(CstpFrameType.Data, (byte)i);
            ReadFrame(CstpFrameType.DpdRequest);
            ReadFrame(CstpFrameType.DpdResponse);
            ReadFrame(CstpFrameType.Data, 77);
            Assert.False(session.TryReadOutbound(out _));
        }
        finally { await registry.FinishAsync(session); }
        Assert.Equal(0, budget.UsedBytes);

        void ReadFrame(CstpFrameType type, byte? expected = null)
        {
            Assert.True(session.TryReadOutbound(out var frame));
            Assert.Equal(type, frame.Type);
            if (expected.HasValue) Assert.Equal(expected.Value, frame.Buffer[CstpCodec.HeaderSize]);
            session.ReturnOutbound(frame);
        }
    }

    [Fact]
    public async Task LiveQueueExpansionIsLimitedToOneConfirmedSession()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { }, sendQueueFrames: 128);
        registry.SetSendQueueCapacity(256);
        var first = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.1", out _, waitForConnect: true));
        var second = Assert.IsType<TunnelConnection>(registry.Start(MemoryTunnelTests.User, "192.0.2.2", out _, waitForConnect: true));
        try
        {
            Assert.Equal(128, first.Snapshot().SendDiagnostics!.DataQueueCapacity);
            registry.ConfirmConnected(first);
            Assert.Equal(256, first.Snapshot().SendDiagnostics!.DataQueueCapacity);
            registry.ConfirmConnected(second);
            Assert.Equal(128, first.Snapshot().SendDiagnostics!.DataQueueCapacity);
            Assert.Equal(128, second.Snapshot().SendDiagnostics!.DataQueueCapacity);
            await registry.FinishAsync(second);
            Assert.Equal(256, first.Snapshot().SendDiagnostics!.DataQueueCapacity);
            Assert.Throws<ArgumentOutOfRangeException>(() => registry.SetSendQueueCapacity(192));
            registry.SetSendQueueCapacity(128);
            Assert.Equal(128, first.Snapshot().SendDiagnostics!.DataQueueCapacity);
        }
        finally
        {
            await registry.FinishAsync(second);
            await registry.FinishAsync(first);
        }
    }

    private sealed class SampleClock : TimeProvider
    {
        internal long Ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Ticks;
    }
}
