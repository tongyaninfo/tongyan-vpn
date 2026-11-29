using System.Collections.Concurrent;
using System.Globalization;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class DaemonActivities(Action<SyslogActivity> publish, TimeProvider clock)
{
    // 分桶键只由代码内的有限枚举组成，不按客户端地址、账号或会话建桶。
    private readonly ConcurrentDictionary<(string App, string Code, int Severity, string Reason), Counter> counters = new();
    private long lastFlush = clock.GetTimestamp();
    private sealed class Counter
    {
        internal long Total;
        internal DateTimeOffset Started;
    }

    internal void Event(string app, string code, int severity, params (string Name, string Value)[] fields) =>
        publish(new SyslogActivity(app, code, severity, fields.ToDictionary(pair => pair.Name, pair => pair.Value)));

    internal void SessionAudit(string reason)
    {
        if (reason == "write-recovered")
            Event("vpn-storage", "session.audit.sampling", 5, ("reasonCode", reason));
        else
            Repeated("vpn-storage", "session.audit.sampling", reason is "buffer-discarded" or "final-write-unconfirmed" or "final-flush-timeout" ? 3 : 4, reason);
    }

    internal void Repeated(string app, string code, int severity, string reason)
    {
        var counter = counters.GetOrAdd((app, code, severity, reason), static _ => new Counter());
        DateTimeOffset started;
        lock (counter)
        {
            if (++counter.Total != 1) return;
            started = counter.Started = clock.GetUtcNow();
        }
        ReportCount(app, code, severity, reason, 1, started);
    }

    internal void Flush(bool force = false)
    {
        long now = clock.GetTimestamp();
        if (!force && clock.GetElapsedTime(lastFlush, now) < TimeSpan.FromMinutes(1)) return;
        lastFlush = now;
        foreach (var (key, counter) in counters)
        {
            long total;
            DateTimeOffset started;
            lock (counter)
            {
                total = counter.Total;
                started = counter.Started;
                counter.Total = 0;
            }
            // 首次异常已立即发出，摘要仅包含窗口中余下的真实事件。
            if (total > 1)
                ReportCount(key.App, key.Code, key.Severity, key.Reason, total - 1, started);
        }
    }

    private void ReportCount(string app, string code, int severity, string reason, long count, DateTimeOffset started)
    {
        // 摘要使用开始时间，目的地切换后旧窗口不会被误送给新服务器。
        publish(new SyslogActivity(app, code, severity, new Dictionary<string, string>
        {
            ["reasonCode"] = reason, ["count"] = count.ToString(CultureInfo.InvariantCulture)
        }) { OccurredAt = started });
    }
}
