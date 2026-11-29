using System.Diagnostics;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 唯一 TUN 读者在包已经入队后停读，等待期间不持有会话队列锁或注册表锁。
internal sealed class TunReadBackpressure(Func<long>? readTimestamp = null)
{
    internal const int HighWatermark = 112, LowWatermark = 96;
    private static readonly long MaxWait = Math.Max(1, Stopwatch.Frequency / 1000), Interval = MaxWait * 20;
    private readonly object signal = new();
    private bool waiting;
    private enum Outcome { Pending, Drained, TimedOut, Cancelled }
    private Outcome outcome;
    private long started, nextStart, waits, drained, timedOut, cancelled, skipped, total, maximum;

    private long Now() => readTimestamp?.Invoke() ?? Stopwatch.GetTimestamp();

    internal bool TryBegin()
    {
        lock (signal)
        {
            // 超时后继续接收。如果深度一直较高，下个预算周期内新接受的包仍可重新触发。
            long now = Now();
            if (waiting || now < nextStart) { skipped++; return false; }
            waiting = true;
            started = now;
            nextStart = now + Interval;
            outcome = Outcome.Pending;
            waits++;
            return true;
        }
    }

    internal void Drained()
    {
        lock (signal)
        {
            if (!waiting || outcome != Outcome.Pending) return;
            outcome = Now() - started < MaxWait ? Outcome.Drained : Outcome.TimedOut;
            Monitor.Pulse(signal);
        }
    }

    internal void Cancel()
    {
        lock (signal)
        {
            if (!waiting || outcome != Outcome.Pending) return;
            outcome = Outcome.Cancelled;
            Monitor.Pulse(signal);
        }
    }

    internal void Wait()
    {
        lock (signal)
        {
            // 记录状态再发通知，因此写者在读者进入 Wait 前就已排空的情况也不会丢失唤醒。
            // Monitor 的最小超时是 1 ms；调度使实际返回晚于截止时，累计实耗仍保留超出的时间。
            if (outcome == Outcome.Pending && Now() - started < MaxWait)
                Monitor.Wait(signal, 1);
            switch (outcome)
            {
                case Outcome.Drained: drained++; break;
                case Outcome.Cancelled: cancelled++; break;
                default: timedOut++; break;
            }
            long elapsed = Now() - started;
            total += elapsed;
            maximum = Math.Max(maximum, elapsed);
            waiting = false;
        }
    }

    internal TunReadBackpressureStats Snapshot(bool enabled, bool applied)
    {
        lock (signal)
        {
            double usPerTick = 1_000_000d / Stopwatch.Frequency;
            return new(enabled, applied, waiting, waits, drained, timedOut, cancelled, skipped,
                total * usPerTick, maximum * usPerTick);
        }
    }
}

internal sealed record TunReadBackpressureStats(bool Enabled, bool Applied, bool Waiting, long WaitCount,
    long DrainedCount, long TimeoutCount, long CancelledCount, long BudgetSkippedCount, double TotalWaitUs, double MaxWaitUs);
