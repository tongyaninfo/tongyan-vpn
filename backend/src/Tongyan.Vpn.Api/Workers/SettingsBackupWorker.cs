using Tongyan.Vpn.Api.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class SettingsBackupWorker(SettingsBackups backups, ApiActivityLog activity, ILogger<SettingsBackupWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan delay = TimeSpan.FromSeconds(15);
            try
            {
                backups.RunDue();
                activity.Availability("vpn-backup", "backup.worker", false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // 配置备份可含凭据，运行日志只记故障类型。失败的触发时间仍可重试。
                if (ex is not BackupDeferredException) activity.Availability("vpn-backup", "backup.worker", true);
                log.LogError("设置备份处理失败，异常类型 {Type}。", ex.GetType().Name);
                delay = TimeSpan.FromMinutes(1);
            }
            await Task.Delay(delay, stoppingToken);
        }
    }
}
