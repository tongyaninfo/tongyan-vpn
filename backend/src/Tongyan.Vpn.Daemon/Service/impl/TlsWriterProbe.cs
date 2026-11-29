using System.Diagnostics;
using System.Numerics;
using Tongyan.Vpn.Daemon.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 只为显式开启的现场会话创建；每项计数只有一个写者（TLS 写者或持有会话队列锁的调用方）。
internal sealed class TlsWriterProbe
{
    internal enum WriterStage { Other, WakePending, SslWrite, SocketSubmit }
    internal enum WireWriteKind { Direct, DuringBatch, BatchEnd }
    private const int MaxTunBatch = 32;
    private static readonly AsyncLocal<TunnelConnection?> WriterOwner = new();
    private static int activeProbes;
    [ThreadStatic] private static int tunPacketIndex;
    [ThreadStatic] private static List<TlsWriterProbe>? tunBatchSessions;
    private readonly Timing wakeToDequeue = new(), fullToDequeue = new(), sslWrite = new();
    private readonly Timing[] wire = [new(), new(), new()];
    private readonly long[] fullByStage = new long[4], fullByTunPacket = new long[MaxTunBatch + 1];
    private readonly long[] fullAttemptsByStage = new long[4];
    private readonly Timing fillToFull = new();
    private readonly Timing batchSendCall = new(), batchSendPending = new();
    private long fillStart, fillEnqueued, fillDequeued, completedFillEnqueued, completedFillDequeued;
    private readonly long[] tunBatchSizes = new long[MaxTunBatch + 1];
    private int stage;
    private bool fullEpisode;
    private long wakeStart, fullStart;

    internal static bool EnabledOnAnySession => Volatile.Read(ref activeProbes) != 0;
    internal static TlsWriterProbe? CurrentWriter =>
        EnabledOnAnySession ? WriterOwner.Value?.WriterProbe : null;
    internal static void Attached() => Interlocked.Increment(ref activeProbes);
    internal static void Detached() => Interlocked.Decrement(ref activeProbes);

    // 在唯一的 CSTP 写者入口设置一次，读者发出的 TLS 告警也走同一底层流，但没有这个身份。
    internal static IDisposable EnterWriterContext(TunnelConnection owner)
    {
        var previous = WriterOwner.Value;
        WriterOwner.Value = owner;
        return new WriterContext(previous);
    }

    private sealed class WriterContext(TunnelConnection? previous) : IDisposable
    {
        public void Dispose() => WriterOwner.Value = previous;
    }

    internal static void SetTunPacketIndex(int index) => tunPacketIndex = index;

    internal void ObserveTunAttempt()
    {
        if (tunPacketIndex == 0) return;
        // 只在有诊断会话的批次登记；同一批最多涉及 32 个会话，通常只有一个。
        var touched = tunBatchSessions ??= [];
        if (touched.Count == 1 && ReferenceEquals(touched[0], this)) return;
        if (!touched.Contains(this)) touched.Add(this);
    }

    internal static void CompleteTunBatch()
    {
        if (tunBatchSessions is { Count: > 0 } touched)
        {
            int size = (uint)tunPacketIndex <= MaxTunBatch ? tunPacketIndex : 0;
            foreach (var probe in touched) probe.tunBatchSizes[size]++;
            touched.Clear();
        }
        tunPacketIndex = 0;
    }

    internal WriterStage SetWriterPhase(WriterStage value)
    {
        var previous = (WriterStage)Volatile.Read(ref stage);
        Volatile.Write(ref stage, (int)value);
        return previous;
    }

    internal void RecordSslWrite(long ticks) => sslWrite.Record(ticks);
    internal void RecordWireWrite(WireWriteKind kind, long ticks) => wire[(int)kind].Record(ticks);

    internal void RecordBatchSendCall(long ticks) => batchSendCall.Record(ticks);
    internal void RecordBatchSendPending(long ticks) => batchSendPending.Record(ticks);

    // 以下队列回调共享 outboundGate。只在 DATA 深度向上经过 75% 时读时钟，
    // 从该次入队之后到首次到顶拒收统计进、出帧数；提前退回低水位的窗口直接舍弃。
    internal void DataEnqueued(int depth, int capacity)
    {
        if (fillStart != 0) fillEnqueued++;
        else if (depth == capacity - capacity / 4)
        {
            fillStart = Stopwatch.GetTimestamp();
            fillEnqueued = fillDequeued = 0;
        }
    }

    internal void CapacityChanged() => fillStart = 0;

    internal void WakeSignalled() => wakeStart = Stopwatch.GetTimestamp();
    internal void SlotAvailable() => fullEpisode = false;

    internal void FirstFull(bool dataCapacityReached)
    {
        var observed = wakeStart != 0 ? WriterStage.WakePending : (WriterStage)Volatile.Read(ref stage);
        fullAttemptsByStage[(int)observed]++;
        if (fillStart != 0 && dataCapacityReached)
        {
            completedFillEnqueued += fillEnqueued;
            completedFillDequeued += fillDequeued;
            fillToFull.Record(Stopwatch.GetTimestamp() - fillStart);
            fillStart = 0;
        }
        // 按包统计之后再去重，原有计数仍按拥塞段统计。
        if (fullEpisode) return;
        fullEpisode = true;
        // 扩容可能在下一次出队之前结束一段拥塞，下一次出队延迟只为仍可匹配的最早事件计一次。
        if (fullStart == 0) fullStart = Stopwatch.GetTimestamp();
        fullByStage[(int)observed]++;
        fullByTunPacket[(uint)tunPacketIndex <= MaxTunBatch ? tunPacketIndex : 0]++;
    }

    internal void Dequeued(bool hasDataSlot, bool data, int depth, int capacity)
    {
        if (data && fillStart != 0)
        {
            if (depth < capacity - capacity / 4) fillStart = 0;
            else fillDequeued++;
        }
        if (wakeStart != 0 || fullStart != 0)
        {
            long now = Stopwatch.GetTimestamp();
            if (wakeStart != 0) { wakeToDequeue.Record(now - wakeStart); wakeStart = 0; }
            if (fullStart != 0) { fullToDequeue.Record(now - fullStart); fullStart = 0; }
        }
        if (hasDataSlot) SlotAvailable();
    }

    // 用累计桶做窗口差分。桶边界以微秒表示，最后一格覆盖超过最大边界的样本。
    internal TlsWriterProbeSnapshot Snapshot() => new(Timing.UpperBounds(), CopyCounters(tunBatchSizes), CopyCounters(fullByTunPacket),
        Volatile.Read(ref fullByStage[(int)WriterStage.Other]), Volatile.Read(ref fullByStage[(int)WriterStage.WakePending]),
        Volatile.Read(ref fullByStage[(int)WriterStage.SslWrite]), Volatile.Read(ref fullByStage[(int)WriterStage.SocketSubmit]),
        wakeToDequeue.Snapshot(), fullToDequeue.Snapshot(), sslWrite.Snapshot(), wire[0].Snapshot(), wire[1].Snapshot(),
        wire[2].Snapshot(), CopyCounters(fullAttemptsByStage), fillToFull.Snapshot(),
        Volatile.Read(ref completedFillEnqueued), Volatile.Read(ref completedFillDequeued),
        batchSendCall.Snapshot(), batchSendPending.Snapshot());

    private static long[] CopyCounters(long[] source)
    {
        var copy = new long[source.Length];
        for (int i = 0; i < source.Length; i++) copy[i] = Volatile.Read(ref source[i]);
        return copy;
    }

    private sealed class Timing
    {
        private const int LastExponent = 16;
        private const int Overflow = LastExponent + 1;
        private static readonly double UsPerTick = 1_000_000d / Stopwatch.Frequency;
        private readonly long[] buckets = new long[Overflow + 1];
        private long total, maximum;
        internal static int[] UpperBounds() => Enumerable.Range(0, Overflow).Select(e => 1 << e).ToArray();

        internal void Record(long ticks)
        {
            double us = ticks * UsPerTick;
            int bucket = us > (1 << LastExponent) ? Overflow : us <= 1 ? 0 :
                BitOperations.Log2((uint)Math.Ceiling(us) - 1) + 1;
            buckets[bucket]++;
            total += ticks;
            if (ticks > maximum) maximum = ticks;
        }

        internal TlsWriterTimingSnapshot Snapshot()
        {
            var samples = CopyCounters(buckets);
            return new(samples.Sum(), Volatile.Read(ref total) * UsPerTick, Volatile.Read(ref maximum) * UsPerTick, samples);
        }
    }
}

internal sealed record TlsWriterTimingSnapshot(long Count, double TotalUs, double MaxUs, long[] Buckets);
internal sealed record TlsWriterProbeSnapshot(int[] LatencyBoundsUs, long[] TunBatchSizes, long[] FullByTunPacket, long FullOther,
    long FullWakePending, long FullSslWrite, long FullSocketSubmit, TlsWriterTimingSnapshot WakeToDequeue,
    TlsWriterTimingSnapshot FullToDequeue, TlsWriterTimingSnapshot SslWrite, TlsWriterTimingSnapshot WireDirect,
    TlsWriterTimingSnapshot WireDuringBatch, TlsWriterTimingSnapshot WireBatchEnd,
    long[] FullAttemptsByStage, TlsWriterTimingSnapshot FillToFull, long CompletedFillEnqueued, long CompletedFillDequeued,
    TlsWriterTimingSnapshot BatchSendCall, TlsWriterTimingSnapshot BatchSendPending);
