using System.Threading.Channels;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class McpCleanupWorker(VpnStore store) : BackgroundService
{
    private readonly Channel<bool> wake = Channel.CreateBounded<bool>(1);
    private volatile string? lastCleanupUtc, cleanupError, auditError;
    internal string? LastCleanupUtc => lastCleanupUtc;
    internal string? CleanupError => cleanupError;
    internal string? AuditError => auditError;
    internal void RequestCleanup() => wake.Writer.TryWrite(true);
    internal void AuditAvailable(bool available) => auditError = available ? null : "MCP 调用审计写入失败。";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var delay = TimeSpan.FromHours(1);
            try
            {
                if (store.IsInitialized())
                {
                    var now = DateTimeOffset.UtcNow;
                    if (store.PruneMcpCalls(now) == 512) delay = TimeSpan.FromMilliseconds(250);
                    lastCleanupUtc = now.ToString("O");
                    cleanupError = null;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                cleanupError = "MCP 调用记录清理失败。";
                delay = TimeSpan.FromMinutes(5);
            }
            using var timer = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            timer.CancelAfter(delay);
            try { await wake.Reader.ReadAsync(timer.Token); }
            catch (OperationCanceledException) when (timer.IsCancellationRequested) { }
        }
    }
}
