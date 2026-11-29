using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class SyslogWorker(SyslogDelivery delivery, VpnStore store, ApiActivityLog events) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await ProcessAsync(stoppingToken); }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }

    private async Task ProcessAsync(CancellationToken stoppingToken)
    {
        int failures = 0;
        int revision = -1;
        DateTimeOffset retryAt = DateTimeOffset.MinValue;
        var nextPrune = DateTimeOffset.MinValue;
        while (!stoppingToken.IsCancellationRequested)
        {
            var delay = TimeSpan.FromSeconds(1);
            try
            {
                events.Flush();
                var settings = store.GetSyslogSettings();
                if (revision != settings.Revision)
                {
                    await delivery.CloseObsoleteConnectionAsync(stoppingToken);
                    failures = 0;
                    retryAt = DateTimeOffset.MinValue;
                    revision = settings.Revision;
                }
                if (DateTimeOffset.UtcNow >= retryAt && DateTimeOffset.UtcNow >= nextPrune)
                {
                    store.PruneSyslog();
                    nextPrune = DateTimeOffset.UtcNow.AddHours(1);
                }
                if (settings.Enabled && DateTimeOffset.UtcNow >= retryAt)
                {
                    int sent = await delivery.DrainAsync(stoppingToken);
                    if (sent > 0)
                    {
                        failures = 0;
                        delay = TimeSpan.Zero;
                    }
                }
            }
            catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException))
            {
                // 首次失败仅写本机。恢复摘要由出站事务在投递成功后生成，这里不发布活动。
                if (failures == 0) WriteLocalFailure(Console.Error, ex);
                failures = Math.Min(1000000, failures + 1);
                retryAt = DateTimeOffset.UtcNow.AddSeconds(Math.Min(60, 1 << Math.Min(6, failures - 1)));
            }
            if (delay > TimeSpan.Zero) await Task.Delay(delay, stoppingToken);
        }
    }

    internal static void WriteLocalFailure(TextWriter output, Exception failure)
    {
        string reason = failure switch
        {
            DeliveryFault { Code: "SYSLOG_CONNECT_FAILED" or "SYSLOG_TLS_FAILED" or "SYSLOG_WRITE_FAILED"
                or "SYSLOG_TIMEOUT" or "SYSLOG_RELP_REJECTED" or "SYSLOG_RELP_INVALID" or "SYSLOG_TARGET_INVALID" } fault => fault.Code,
            SqliteException or IOException or InvalidDataException or UnauthorizedAccessException => "SYSLOG_STORAGE_FAILED",
            _ => "SYSLOG_WORKER_FAILED"
        };
        // 本机输出也只含固定原因码。标准错误流本身写入失败时，仍执行原来的退避重试。
        try { output.WriteLine($"vpn-syslog syslog.delivery.failed severity=3 reasonCode={reason}"); }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        events.Flush(force: true);
    }
}
