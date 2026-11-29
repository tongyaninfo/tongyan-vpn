using System.Diagnostics;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 每个注册表只有一个 TUN 读者和一个可挂起的原包；不为每个包分配任务、事件或定时器。
internal sealed class SingleTunQueueWait
{
    private static readonly long MaxWait = Math.Max(1, Stopwatch.Frequency / 1000);
    private static readonly long Window = MaxWait * 20;
    private readonly object signal = new();
    private bool notified;
    private long started, deadline, windowStart, spent;
    internal bool Active { get; private set; }

    // 开始和结束由注册表锁串行化。若操作系统延迟调度，实耗超过预算的部分也要扣除。
    internal bool TryStart(long now)
    {
        if (Active) throw new InvalidOperationException("A TUN packet is already pending.");
        AdvanceWindow(now);
        if (spent >= MaxWait) return false;
        started = now;
        deadline = Math.Min(now + MaxWait - spent, windowStart + Window);
        lock (signal) notified = false;
        Active = true;
        return true;
    }

    internal void Notify()
    {
        lock (signal)
        {
            notified = true;
            Monitor.Pulse(signal);
        }
    }

    internal bool Wait()
    {
        lock (signal)
        {
            if (!notified && Stopwatch.GetTimestamp() < deadline)
                Monitor.Wait(signal, 1);
            return notified && Stopwatch.GetTimestamp() < deadline;
        }
    }

    internal long Finish(long now)
    {
        long elapsed = now - started;
        AdvanceWindow(now);
        spent += now - Math.Max(started, windowStart);
        Active = false;
        return elapsed;
    }

    private void AdvanceWindow(long now)
    {
        if (now - windowStart < Window) return;
        windowStart = now - now % Window;
        spent = 0;
    }
}
