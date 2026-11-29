using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    // 在后台落盘前按事件裁剪字段。审计原始 target、例外正文和与该事件无关的身份字段不随副本外发。
    private static bool AllowedSyslogField(SyslogActivity activity, string field)
    {
        if (field is "auditId" or "actorName")
            return activity.OriginId.HasValue && AuditClassification(activity.EventCode)?.App == activity.AppName;

        return activity.EventCode switch
        {
            "admin.login" or "admin.login.denied" or "vpn.login" or "vpn.login.denied" => field == "sourceIp",
            "auth.lock" or "auth.unlock.expired" => field == "scope",
            "user.create" or "user.update" => field is "objectId" or "revision" or "allowMultiLogin"
                or "allowIntraGroupAccess" or "allowCrossGroupAccess",
            "group.create" or "group.update" => field is "objectId" or "policyRevision" or "allowIntraGroupAccess",
            "user.delete" or "user.reset-password" or "group.delete" => field == "objectId",
            "system.initialize" => field == "managementPort",
            "settings.update" or "management.listener.request" => field is "revision" or "port",
            "client.downloads.update" or "session.retention.update" or "email.settings.update"
                or "storage.migrated" or "backup.schedule.changed" or "security.ip_location.update"
                or "security.rule.update" or "security.password_policy.update" or "security.login_rule.update" => field == "revision",
            "security.ban.create" or "security.ban.release" => field is "objectId" or "sourceIp",
            "certificate.replace" => field is "fingerprint" or "expiresUtc" or "effectiveAt" or "revision",
            "cert.loaded" => field == "fingerprint",
            "vpn.listener.request" or "vpn.listener.applied" or "vpn.listener.failed" or "vpn.listener.unconfirmed"
                => field is "port" or "revision" or "requestId" or "reasonCode",
            "vpn.tun.name.request" or "vpn.tun.name.applied" or "vpn.tun.name.failed" or "vpn.tun.name.unconfirmed"
                => field is "requestId" or "reasonCode",
            "listener.bind.failed" or "listener.rebind.failed" => field is "port" or "reasonCode",
            "daemon.ready" => field == "port",
            "session.disconnect.request" or "session.disconnect.confirmed" or "session.disconnect.failed"
                or "session.disconnect.unconfirmed" => field is "sessionId" or "requestId",
            "session.connected" => field is "sessionId" or "userId" or "groupId" or "policyRevision",
            "session.disconnected" => field is "sessionId" or "userId" or "address" or "reasonCode"
                or "rxBytes" or "txBytes" or "durationSeconds",
            "lease.allocated" or "lease.released" => field is "sessionId" or "userId" or "groupId" or "address" or "policyRevision",
            "lease.recovered" => field is "leases" or "sessions",
            "pool.exhausted" or "pool.recovered" => field is "groupId" or "policyRevision",
            "storage.release.failed" => field == "sessionId",
            "protocol.cstp.negotiated" => field is "mtu" or "sessionId",
            "protocol.tls.negotiated" => field == "protocol",
            "protocol.form.negotiated" or "download.source.recovered" => field == "reasonCode",
            "syslog.enabled" or "syslog.disabled" or "syslog.changed" or "syslog.tls.unverified"
                => field is "revision" or "protocol" or "port",
            "syslog.recovered" or "syslog.dropping" or "syslog.drops.recovered" => field is "count" or "startedAt" or "endedAt",
            "framework.critical" or "framework.error" or "framework.warning" => field is "category" or "eventNumber" or "scope" or "count",
            "ui.render-failed" or "ui.ui-recoverable" => field is "pageCode" or "errorCode",
            "mail.delivery.accepted" or "mail.delivery.retry" or "mail.delivery.unknown"
                or "mail.delivery.failed" or "mail.delivery.suppressed" => field is "objectId" or "reasonCode" or "count",
            "mail.queue.suppressed" => field is "reasonCode" or "count",
            "email.test.accepted" or "email.test.retry" or "email.test.failed" or "email.test.unknown"
                or "email.test.suppressed" => field is "objectId" or "reasonCode" or "count",
            "settings.backup.restore" or "backup.restore.pending" or "backup.plan.recovered" => field == "requestId",
            "backup.download" or "backup.published" or "backup.scheduled" or "backup.imported"
                or "backup.protected" or "backup.removed" => field == "objectId",
            "backup.cleanup.completed" or "backup.cleanup.deferred" or "backup.cleanup.recovered"
                or "retention.pruned" => field == "count",
            // 属于窗口汇总的事件只接受数量和由调用点给定的有限原因码。
            "auth.group.denied" or "auth.input.denied" or "auth.rate.limited" or "auth.ticket.denied" or "auth.ticket.full"
                or "policy.admission.denied" or "lease.admission.conflict" or "protocol.rejected" or "tun.packet.dropped"
                or "tun.write.failed" or "connection.rejected" or "connection.failed" or "ipc.request.failed"
                or "traffic.sampling" or "session.audit.sampling" or "security.sampling" or "download.capacity" or "download.completed"
                or "download.source.failed" => field is "count" or "reasonCode",
            "auth.origin" or "auth.csrf" or "auth.revoked" or "auth.limit" or "setup.local.only" or "admin.login.invalid"
                or "system.failure" or "ui.unavailable" or "cert.import.rejected" or "cert.replace.failed"
                or "audit.write.failed" => field == "count",
            _ => false
        };
    }
}
