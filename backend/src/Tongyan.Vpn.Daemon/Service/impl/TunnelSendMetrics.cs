using System.Diagnostics;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class TunnelSendMetrics(TimeProvider? clock = null)
{
    // 同一会话的发送队列锁保护所有计数。每 64 个成功入队的 DATA 随机选择一个，
    // 避免固定抽中每个周期性突发的第一个包或最后一个包。
    private const int SampleStride = 64;
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private int nextSampleOffset, queuePeak, dataQueuePeak;
    private long dataAccepted, dataFull, dataBudgetRejected, controlAccepted, controlFull, controlBudgetRejected;
    private long tunFirstFull, tunWaitCount, tunWaitRecovered, tunWaitTimeout, tunWaitAborted, tunWaitBudgetSkipped, tunWaitTicks;
    private long tlsWriteCount, totalWriteTicks, maxWriteTicks;
    private static readonly double[] ResidenceBoundsMs =
        [0, 0.125, 0.25, 0.5, 1, 2, 4, 6, 8, 10, 12, 16, 20, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 2048, 4096];
    private long[]? residenceBuckets;
    private long residenceSamples;
    private double maxResidenceMs;

    internal long SampleEnqueueTimestamp(CstpFrameType type)
    {
        if (type != CstpFrameType.Data) return -1;
        int offset = (int)(dataAccepted % SampleStride);
        if (offset == 0) nextSampleOffset = Random.Shared.Next(SampleStride);
        return offset == nextSampleOffset ? time.GetTimestamp() : -1;
    }

    internal void QueueEnqueued(CstpFrameType type, int depth, int dataDepth)
    {
        if (depth > queuePeak) queuePeak = depth;
        if (dataDepth > dataQueuePeak) dataQueuePeak = dataDepth;
        if (type == CstpFrameType.Data) dataAccepted++;
        else controlAccepted++;
    }

    internal void QueueFull(CstpFrameType type)
    {
        if (type == CstpFrameType.Data) dataFull++;
        else controlFull++;
    }

    internal void QueueBudgetRejected(CstpFrameType type)
    {
        if (type == CstpFrameType.Data) dataBudgetRejected++;
        else controlBudgetRejected++;
    }

    // 首次满与等待仅诊断暂态拥塞。成功、最终队满与租约预算拒收沿用各自的唯一计数入口。
    internal void TunQueueFirstFull() => tunFirstFull++;
    internal void TunWaitBudgetSkipped() => tunWaitBudgetSkipped++;
    internal void TunWaitAborted() => tunWaitAborted++;

    internal void TunWaitCompleted(bool recovered, bool timedOut, long elapsedTicks)
    {
        tunWaitCount++;
        tunWaitTicks += elapsedTicks;
        if (recovered) tunWaitRecovered++;
        if (timedOut) tunWaitTimeout++;
    }

    internal void QueueDequeued(OutboundFrame frame)
    {
        if (frame.SampledAt < 0) return;
        double elapsedMs = time.GetElapsedTime(frame.SampledAt).TotalMilliseconds;
        // 仅有样本的会话分配一次定长直方图。最后一个桶累积超出上界的长等待。
        residenceBuckets ??= new long[ResidenceBoundsMs.Length + 1];
        int bucket = Array.BinarySearch(ResidenceBoundsMs, elapsedMs);
        residenceBuckets[bucket < 0 ? ~bucket : bucket]++;
        residenceSamples++;
        if (elapsedMs > maxResidenceMs) maxResidenceMs = elapsedMs;
    }

    private double? ResidenceP99Ms()
    {
        if (residenceBuckets == null) return null;
        long remaining = residenceSamples - residenceSamples / 100; // 最接近第 99 百分位的向上取整排名。
        for (int i = 0; i < ResidenceBoundsMs.Length; i++)
        {
            remaining -= residenceBuckets[i];
            if (remaining <= 0) return Math.Min(ResidenceBoundsMs[i], maxResidenceMs);
        }
        return maxResidenceMs;
    }

    internal void TlsWriteCompleted(long elapsedTicks)
    {
        // 发送者在 WriteAsync 结束时已停止计时，等待队列锁的耗时不会计入 TLS 写入。
        tlsWriteCount++;
        totalWriteTicks += elapsedTicks;
        if (elapsedTicks > maxWriteTicks) maxWriteTicks = elapsedTicks;
    }

    internal void BatchSubmitted(long elapsed, long lastWrite)
    {
        // 保持一帧计一次写。底层提交时间只计一次，并归入该批最后一帧的峰值。
        totalWriteTicks += elapsed;
        maxWriteTicks = Math.Max(maxWriteTicks, elapsed + lastWrite);
    }

    internal TunnelSendDiagnostics Snapshot(int queueDepth, int dataDepth, int dataQueueCapacity)
    {
        double msPerTick = (double)TimeSpan.MillisecondsPerSecond / Stopwatch.Frequency;
        return new(queueDepth, queuePeak, dataFull + controlFull, tlsWriteCount,
            tlsWriteCount == 0 ? null : totalWriteTicks * msPerTick / tlsWriteCount,
            tlsWriteCount == 0 ? null : maxWriteTicks * msPerTick)
        {
            DataQueueCapacity = dataQueueCapacity,
            DataQueueDepth = dataDepth,
            DataQueuePeak = dataQueuePeak,
            DataEnqueueAttempts = dataAccepted + dataFull + dataBudgetRejected + tunWaitAborted,
            DataQueueFullCount = dataFull,
            DataBudgetRejectedCount = dataBudgetRejected,
            TunQueueFirstFullCount = tunFirstFull,
            TunQueueWaitCount = tunWaitCount,
            TunQueueWaitRecoveredCount = tunWaitRecovered,
            TunQueueWaitTimeoutCount = tunWaitTimeout,
            TunQueueWaitAbortedCount = tunWaitAborted,
            TunQueueWaitBudgetSkippedCount = tunWaitBudgetSkipped,
            TunQueueWaitTotalMs = tunWaitTicks * msPerTick,
            ControlEnqueueAttempts = controlAccepted + controlFull + controlBudgetRejected,
            ControlQueueFullCount = controlFull,
            ControlBudgetRejectedCount = controlBudgetRejected,
            DataQueueResidenceSamples = residenceSamples,
            DataQueueResidenceP99Ms = ResidenceP99Ms()
        };
    }
}
