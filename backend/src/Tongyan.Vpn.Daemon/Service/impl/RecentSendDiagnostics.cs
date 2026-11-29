using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class RecentSendDiagnostics(TimeProvider? clock = null)
{
    internal const int Capacity = 64;
    internal static readonly TimeSpan Retention = TimeSpan.FromMinutes(15);
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly Lock gate = new();
    private readonly Queue<(long Timestamp, RecentSessionSendDiagnostics Summary)> completed = new();

    internal void Record(TunnelSessionInfo session)
    {
        if (session.SendDiagnostics is not { } diagnostics) return;
        lock (gate)
        {
            long now = time.GetTimestamp();
            TrimExpired(now);
            if (completed.Count == Capacity) completed.Dequeue();
            completed.Enqueue((now, new(session.Id, time.GetUtcNow(), session.BytesReceived, session.BytesSent, diagnostics)));
        }
    }

    internal RecentSessionSendDiagnostics[] Read()
    {
        lock (gate)
        {
            TrimExpired(time.GetTimestamp());
            return completed.Reverse().Select(entry => entry.Summary).ToArray();
        }
    }

    internal void Prune()
    {
        lock (gate) TrimExpired(time.GetTimestamp());
    }

    private void TrimExpired(long now)
    {
        // 用单调时钟计算留存时间，系统校时不会使旧摘要被延长或提早淘汰。
        while (completed.TryPeek(out var item) && time.GetElapsedTime(item.Timestamp, now) >= Retention)
            completed.Dequeue();
    }
}
