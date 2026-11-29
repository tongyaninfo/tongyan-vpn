using System.Diagnostics;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// 接收完成和处理完成在独立读者档可能来自不同任务，各自有一个顺序生产者。
internal sealed class DtlsReceiveTimings
{
    private const int SamplingMask = 255;
    private readonly Lock totalsLock = new();
    private readonly TunnelForwardTimings forwardBreakdown = new();
    private int receiveSequence, processSequence;
    private long lastSampledReceive;
    private long repostCount, repostTicks;
    private long processedCount, gateTicks, nativeTicks, forwardTicks;

    internal void AfterReceive()
    {
        if ((++receiveSequence & SamplingMask) == 0)
            lastSampledReceive = Stopwatch.GetTimestamp();
    }

    internal void BeforeReceive()
    {
        if (lastSampledReceive == 0) return;
        long elapsed = Stopwatch.GetTimestamp() - lastSampledReceive;
        lastSampledReceive = 0;
        lock (totalsLock)
        {
            repostCount++;
            repostTicks += elapsed;
        }
    }

    internal ProcessingSample BeginProcessing() => new((++processSequence & SamplingMask) == 0 ? this : null);

    internal struct ProcessingSample(DtlsReceiveTimings? owner)
    {
        private long gateWait, nativeWork;
        internal readonly long Timestamp() => owner == null ? 0 : Stopwatch.GetTimestamp();
        internal readonly TunnelForwardTimings? ForwardBreakdown => owner?.forwardBreakdown;

        internal Lock.Scope Enter(Lock gate)
        {
            long before = Timestamp();
            var scope = gate.EnterScope();
            if (owner != null) gateWait += Stopwatch.GetTimestamp() - before;
            return scope;
        }

        internal void EndNative(long from)
        {
            if (owner != null) nativeWork += Stopwatch.GetTimestamp() - from;
        }

        internal readonly void EndForwarding(long from)
        {
            // 直接转发和独立工作者在实际 RouteFromClient 返回时计入，均不含排队。
            if (owner == null) return;
            long ticks = Stopwatch.GetTimestamp() - from;
            lock (owner.totalsLock) owner.forwardTicks += ticks;
        }

        internal readonly void Complete() => owner?.AddProcessingSample(gateWait, nativeWork);
    }

    private void AddProcessingSample(long gateWait, long nativeWork)
    {
        lock (totalsLock)
        {
            processedCount++;
            gateTicks += gateWait;
            nativeTicks += nativeWork;
        }
    }

    internal DtlsTrialReceiveDiagnostics Snapshot(int mode, int requested, int effective,
        bool queuedReaderActive, int peak, long fullDrops, long invalid)
    {
        const double usPerSecond = 1_000_000d;
        double usPerTick = usPerSecond / Stopwatch.Frequency;
        lock (totalsLock)
        {
            return new(mode, requested, effective, queuedReaderActive, peak, fullDrops, invalid,
                processedCount, gateTicks * usPerTick, nativeTicks * usPerTick, forwardTicks * usPerTick,
                repostCount, repostTicks * usPerTick) { ForwardBreakdown = forwardBreakdown.Snapshot() };
        }
    }
}
