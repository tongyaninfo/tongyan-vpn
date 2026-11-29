using System.Security.Cryptography;
using System.Globalization;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Service.impl;

internal sealed class EmailDelivery(VpnStore store, IEmailTransport transport, MemoryUserMailPasswords passwords) : IDisposable
{
    // API 单实例锁和持久化领取共同生效；手动测试与后台消费共用一个投递槽。
    private readonly SemaphoreSlim sending = new(1);

    internal async Task<bool> DeliverOneAsync(string? id, CancellationToken token)
    {
        await sending.WaitAsync(token);
        try
        {
            var job = store.ClaimEmail(id, passwords.Forget);
            if (job == null) return false;
            var message = job.Message;
            var messageId = message.Record.Id;
            EmailContent content;
            if (message.Html != null && message.PlainText != null)
                content = new(message.Record.Subject, message.Html, message.PlainText);
            else
            {
                content = EmailTemplates.Render(message);
                if (!store.SaveEmailSnapshot(messageId, job.Attempt, content.Subject, content.Html, content.PlainText)) return false;
            }
            var started = false;
            bool Begin() => started = store.BeginEmailTransport(messageId, job.Attempt);
            EmailTransportResult outcome;
            try
            {
                if (message.Context.IncludesNewPassword)
                {
                    // 渲染快照已经落盘。仅在发往用户本人的副本中注入本次明文，绝不把该副本传回仓储。
                    var password = passwords.Read(messageId);
                    if (message.Record.Kind is not ("userCreated" or "userUpdated") || password == null)
                    {
                        store.FinishEmail(messageId, job.Attempt, "failed", "EMAIL_PASSWORD_UNAVAILABLE");
                        return true;
                    }
                    content = EmailTemplates.Render(message, password);
                }
                outcome = await transport.SendAsync(job, content, store.ReadSmtpCredential(job.Settings.Revision), Begin, token);
            }
            catch (StoreFault e) when (!started && e.Status == 409) { outcome = new("retry", "SMTP_CONFIG_CHANGED"); }
            catch (Exception ex) when (ex is StoreFault or CryptographicException or InvalidDataException or UnauthorizedAccessException or FormatException)
            { outcome = new("failed", "SMTP_CONFIG_INVALID"); }
            catch (Exception ex) when (ex is not (OutOfMemoryException or SqliteException))
            { outcome = started ? new("unknown", "SMTP_ACK_UNKNOWN") : new("retry", "SMTP_CONNECTION_FAILED"); }
            // 故障结果仅保存自身定义的类别，避免 SMTP 服务商回显账号、口令或目标地址。
            store.FinishEmail(messageId, job.Attempt, outcome.Status, outcome.ErrorCode);
            if (message.Context.IncludesNewPassword)
            {
                // 通过实际落盘状态判断终态，涵盖重试耗尽和发送前被撤销的任务。
                var status = store.GetEmailMessage(messageId).Record.Status;
                if (status is not ("pending" or "retry" or "sending"))
                    passwords.Forget(long.Parse(messageId, CultureInfo.InvariantCulture));
            }
            return true;
        }
        finally { sending.Release(); }
    }

    public void Dispose() => sending.Dispose();
}
