using System.Diagnostics;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

// 只有选中的 DTLS 密文报会携带此采样器；一份密文中的多个 DATA 独立计数。
internal sealed class TunnelForwardTimings
{
    private readonly Lock gate = new();
    private struct Duration { internal long Count, Ticks; }
    private Duration registry, tun, audit, accounting;

    internal long Timestamp() => Stopwatch.GetTimestamp();
    internal void AcquiredRegistry(long start) => Record(ref registry, start);
    internal void WroteTun(long start) => Record(ref tun, start);
    internal void Audited(long start) => Record(ref audit, start);
    internal void Accounted(long start) => Record(ref accounting, start);

    private void Record(ref Duration duration, long start)
    {
        long ticks = Stopwatch.GetTimestamp() - start;
        lock (gate)
        {
            duration.Count++;
            duration.Ticks += ticks;
        }
    }

    internal DtlsForwardDiagnostics Snapshot()
    {
        double us = 1_000_000d / Stopwatch.Frequency;
        lock (gate)
        {
            return new(registry.Count, registry.Ticks * us, tun.Count, tun.Ticks * us,
                audit.Count, audit.Ticks * us, accounting.Count, accounting.Ticks * us);
        }
    }
}
