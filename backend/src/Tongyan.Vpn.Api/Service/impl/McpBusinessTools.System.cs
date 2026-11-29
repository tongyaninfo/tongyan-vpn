using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>发送与恢复有时已产生副作用。工具失败结果仍须携带业务返回的回执。</summary>
internal sealed class McpBusinessFailure(int status, string code, string message, object? data) : Exception(message)
{
    internal int Status { get; } = status;
    internal string Code { get; } = code;
    internal object? DataValue { get; } = data;
}

internal static partial class McpBusinessTools
{
    private sealed record GeneralSettings(string Title, string ClientHost, int Revision);
    private sealed record PortSettings(int VpnPort, int Revision);
    private sealed record Apply(int Revision, bool Confirmed);
    private sealed record MessageFilter(string? Kind = null, string? Status = null, string? Recipient = null,
        string? From = null, string? To = null, int Page = 1, int PageSize = 50);
    private sealed record BackupDelete(string Id, string Sha256, bool Confirmed);
    private sealed record BackupRestore(string Id, string Sha256, string TargetRevision, bool Confirmed);
    private static IEnumerable<Registration> SystemTools()
    {
        const string system = "系统、监听与证书", downloads = "客户端下载安装包", mail = "邮件通知",
            syslog = "Syslog 转发", backup = "备份与恢复";
        yield return Tool<Empty>("vpn_system_get", system, "查询系统标题、端口和接入主机", false, (c,_) =>
        {
            var s = c.Store.GetSettings()!;
            return new { s.Title, s.ClientHost, s.VpnPort, s.Hostname, s.Revision };
        });
        yield return Tool<GeneralSettings>("vpn_system_update", system, "修改服务器标题和 VPN 接入主机", true, (c,a) =>
        {
            var settings = c.Store.GetSettings()!;
            EnsureRevision(settings.Revision, a.Revision);
            var saved = c.ManagementListener.WithVpnPort(settings.VpnPort, () =>
                c.Service<ServerTlsIdentity>().UpdateSettings(new(a.Title, settings.VpnPort, a.Revision, a.ClientHost), c.Actor, c.Credential));
            return new { saved.Title, saved.ClientHost, saved.Revision };
        });
        yield return Tool<PortSettings>("vpn_port_configure", system, "修改待应用的 VPN 监听端口", true, (c,a) =>
        {
            var settings = c.Store.GetSettings()!;
            EnsureRevision(settings.Revision, a.Revision);
            var saved = c.ManagementListener.WithVpnPort(a.VpnPort, () =>
                c.Service<ServerTlsIdentity>().UpdateSettings(new(settings.Title, a.VpnPort, a.Revision, settings.ClientHost), c.Actor, c.Credential));
            return new { saved.VpnPort, saved.Revision };
        });
        yield return AsyncTool<Empty>("vpn_listener_status", system, "查询配置端口与实际监听状态", false,
            async (c,_) => await ListenerState(c));
        yield return AsyncTool<Apply>("vpn_listener_apply", system, "应用 VPN 监听端口", true, async (c,a) =>
        {
            Confirm(a.Confirmed);
            var settings = c.Store.GetSettings()!;
            EnsureRevision(settings.Revision, a.Revision);
            await ListenerRoutes.ApplyAsync(Tunnel(c), c.Store, c.ManagementListener, settings, c.Actor, c.Credential);
            return ListenerRoutes.Status(settings, c.ManagementListener.ListeningPort, settings.VpnPort);
        });
        yield return Tool<Empty>("vpn_certificate_get", system, "查看服务端 TLS 证书详情", false,
            (c,_) => c.Service<ServerTlsIdentity>().GetSettings()?.CertificateInfo);
        yield return Tool<ServerCertificateRequest>("vpn_certificate_rotate", system, "轮换服务端 TLS 证书及配套私钥", true,
            (c,a) =>
            {
                var saved = c.Service<ServerTlsIdentity>().Replace(a, c.Actor, c.Credential);
                return new { saved.CertificateInfo, saved.Revision };
            });
        yield return Tool<Empty>("vpn_downloads_get", downloads, "查询客户端下载源与启用状态", false,
            (c,_) => c.Store.GetClientDownloads());
        yield return Tool<ClientDownloadSettings>("vpn_downloads_update", downloads, "更新客户端下载清单", true,
            (c,a) => c.Store.SaveClientDownloads(a, c.Actor, c.Credential));
        yield return Tool<Empty>("vpn_email_settings", mail, "读取 SMTP 配置及通知规则", false, (c,_) => c.Store.GetEmailSettings());
        yield return Tool<EmailSettingsRequest>("vpn_email_configure", mail, "保存 SMTP 配置及通知规则", true,
            (c,a) => new { c.Store.SaveEmailSettings(a, c.Actor, c.Credential).Revision });
        yield return Tool<MessageFilter>("vpn_email_messages", mail, "查询邮件投递记录", false, (c,a) =>
            c.Store.ListEmailMessages(a.Page, a.PageSize, a.Kind, a.Status, a.Recipient, OptionalTime(a.From), OptionalTime(a.To)));
        yield return Tool<ById>("vpn_email_message", mail, "查看邮件内容与投递详情", false, (c,a) =>
        {
            if (!QueryValues.IsId(a.Id)) throw StoreFault.Invalid("邮件记录编号无效。");
            return c.Store.GetEmailMessage(a.Id);
        });
        yield return AsyncTool<EmailTestRequest>("vpn_email_test", mail, "向配置中的收件人发送测试邮件", true, async (c,a) =>
        {
            var record = c.Store.QueueTestEmail(a, c.Actor, c.Credential);
            await c.Service<EmailDelivery>().DeliverOneAsync(record.Id, c.Token);
            var receipt = c.Store.GetEmailMessage(record.Id);
            return receipt.Record.Status switch
            {
                "accepted" => receipt,
                "pending" => throw new McpBusinessFailure(429, "EMAIL_HOURLY_LIMIT", "测试邮件已排队，请按编号查看结果。", receipt),
                _ => throw new McpBusinessFailure(503, receipt.Record.ErrorCode ?? "SMTP_NOT_ACCEPTED", "SMTP 尚未确认接受测试邮件。", receipt)
            };
        });
        yield return Tool<Empty>("vpn_syslog_settings", syslog, "查询 Syslog 目标与配置", false, (c,_) =>
        {
            var s = c.Store.GetSyslogSettings();
            return new { s.Enabled, s.Protocol, s.Host, s.Port, s.IgnoreSslErrors, s.Revision, hostname = SyslogMessage.Hostname(Environment.MachineName) };
        });
        yield return Tool<Empty>("vpn_syslog_status", syslog, "查询 Syslog 投递状态", false, (c,_) => c.Service<SyslogDelivery>().Status());
        yield return AsyncTool<SyslogSettings>("vpn_syslog_configure", syslog, "保存 Syslog 目标和传输配置", true,
            async (c,a) => await c.Service<SyslogDelivery>().SaveAsync(a, c.Actor, c.Credential, c.Token));
        yield return AsyncTool<SyslogTestRequest>("vpn_syslog_test", syslog, "发送 Syslog 测试消息", true, async (c,a) =>
        {
            var result = await c.Service<SyslogDelivery>().TestAsync(a.Revision, c.Actor, c.Credential, c.Token);
            return result.Success ? result.Data : throw new McpBusinessFailure(503, result.Code, result.Message, result.Data);
        });
        yield return Tool<Empty>("vpn_backups_list", backup, "查询备份清单", false, (c,_) => c.Service<SettingsBackups>().List());
        yield return Tool<ById>("vpn_backup_preview", backup, "预检备份并取得恢复修订", false,
            (c,a) => c.Service<SettingsBackups>().Preview(a.Id, c.Actor, c.Credential));
        yield return Tool<BackupCreateRequest>("vpn_backup_create", backup, "创建配置备份", true,
            (c,a) => c.Service<SettingsBackups>().Create(a.Format, c.Actor, c.Credential));
        yield return Tool<BackupDelete>("vpn_backup_delete", backup, "删除指定配置备份", true, (c,a) =>
        {
            Confirm(a.Confirmed);
            c.Service<SettingsBackups>().Remove(a.Id, a.Sha256, c.Actor, c.Credential);
            return true;
        });
        yield return AsyncTool<BackupRestore>("vpn_backup_restore", backup, "按预检摘要和目标修订恢复配置", true, async (c,a) =>
        {
            try
            {
                var ports = await c.Service<SyslogDelivery>().ChangeConfigurationAsync(() =>
                    c.Service<SettingsBackups>().Restore(a.Id, new(a.Sha256, a.TargetRevision, a.Confirmed), c.Actor, c.Credential), c.Token);
                c.Service<RetentionWorker>().RequestCleanup();
                string listenerState = ports.PreviousPort == ports.RestoredPort ? "unchanged" :
                    await ListenerRoutes.ApplyRestoredPortAsync(c.Store, c.ManagementListener, c.Actor, ports.RestoredPort, c.Credential);
                return new { restored = true, listenerState };
            }
            catch (BackupDeferredException)
            {
                throw new McpBusinessFailure(503, "BACKUP_RESTORE_PENDING", "配置已恢复，备份计划尚待同步。", new { restored = true });
            }
        });
        yield return Tool<Empty>("vpn_backup_schedule_get", backup, "读取自动备份计划", false,
            (c,_) => c.Service<SettingsBackups>().Schedule());
        yield return Tool<BackupScheduleInput>("vpn_backup_schedule_set", backup, "修改自动备份计划", true,
            (c,a) => c.Service<SettingsBackups>().SaveSchedule(a, c.Actor, c.Credential));
    }
}
