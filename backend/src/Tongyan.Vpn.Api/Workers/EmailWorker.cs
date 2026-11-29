using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class EmailWorker(VpnStore store, EmailDelivery delivery, MemoryUserMailPasswords passwords,
    ApiActivityLog activity, ILogger<EmailWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var maintainAt = DateTimeOffset.MinValue;
        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            var delay = TimeSpan.FromSeconds(2);
            try
            {
                var now = DateTimeOffset.UtcNow;
                if (now >= maintainAt)
                {
                    passwords.Prune();
                    store.MaintainEmail();
                    maintainAt = now.AddMinutes(1);
                }
                if (await delivery.DeliverOneAsync(null, stoppingToken)) delay = TimeSpan.Zero;
                if (failures != 0) activity.Availability("vpn-mail", "mail.queue", false);
                failures = 0;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // 只保留错误类型，阻断日志中可能携带的消息原文和认证凭据。
                if (failures == 0)
                {
                    activity.Availability("vpn-mail", "mail.queue", true);
                    logger.LogError("邮件队列暂不可用，异常类型 {Type}。", ex.GetType().Name);
                }
                failures = Math.Min(6, failures + 1);
                delay = TimeSpan.FromSeconds(Math.Min(60, 1 << failures));
            }
            if (delay != TimeSpan.Zero) await Task.Delay(delay, stoppingToken);
        }
    }
}
