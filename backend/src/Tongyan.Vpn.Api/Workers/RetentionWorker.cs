using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Storage.Service.impl;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class RetentionWorker : BackgroundService
{
    private readonly VpnStore _store;
    internal int DefaultHistoryDays { get; }
    private readonly SemaphoreSlim wake = new(0, 1);
    private readonly int _auditDays;
    private readonly int _trafficDays;
    private readonly ApiActivityLog activity;
    private readonly BufferedSyslogActivities events;

    public RetentionWorker(VpnStore store, IConfiguration configuration, ApiActivityLog activity, BufferedSyslogActivities events)
    {
        _store = store;
        this.activity = activity;
        this.events = events;
        DefaultHistoryDays = ReadDays(configuration, "Vpn:HistoryRetentionDays", 90);
        _auditDays = ReadDays(configuration, "Vpn:AuditRetentionDays", 180);
        _trafficDays = ReadDays(configuration, "Vpn:TrafficRetentionDays", 90);
    }

    private static int ReadDays(IConfiguration configuration, string key, int fallback)
    {
        var value = configuration.GetValue(key, fallback);
        return value is >= 1 and <= 3650 ? value : throw new InvalidOperationException($"{key} 必须在 1 至 3650 天之间。");
    }

    // 设置事务提交后唤醒清理；合并连续修改，下一批在自己的事务内读取最新天数。
    internal void RequestCleanup()
    {
        lock (wake)
        {
            if (wake.CurrentCount == 0) wake.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        long total = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan delay;
            try
            {
                var result = _store.PruneExpiredWithCounts(DateTimeOffset.UtcNow, DefaultHistoryDays, _auditDays, _trafficDays);
                total += result.History + result.Audit + result.Logins + result.Failures + result.Traffic + result.Resources
                    + result.SecurityEvents + result.ReleasedSecurityBans + result.ArchivedSecurityEvidence;
                if (!result.More && total > 0)
                {
                    events.Publish(new("vpn-storage", "retention.pruned", 6,
                        new Dictionary<string,string> { ["count"] = total.ToString(System.Globalization.CultureInfo.InvariantCulture) }));
                    total = 0;
                }
                activity.Availability("vpn-storage", "retention", false);
                delay = result.More ? TimeSpan.FromMilliseconds(250) : TimeSpan.FromHours(1);
            }
            catch (SqliteException ex)
            {
                activity.Availability("vpn-storage", "retention", true);
                Console.Error.WriteLine($"留存清理失败，SQLite 错误码 {ex.SqliteErrorCode}。");
                delay = TimeSpan.FromMinutes(5);
            }
            try { await wake.WaitAsync(delay, stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
        }
    }
}
