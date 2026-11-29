using System.Globalization;
using System.Runtime.CompilerServices;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private readonly ConditionalWeakTable<SqliteTransaction, List<SyslogActivity>> pendingActivities = new();
    private BufferedSyslogActivities? activityPublisher;
    private readonly object startupGate = new();
    private readonly Dictionary<string, SyslogActivity> startupActivities = new(StringComparer.Ordinal);

    public void AttachSyslogPublisher(BufferedSyslogActivities publisher)
    {
        ArgumentNullException.ThrowIfNull(publisher);
        lock (startupGate)
        {
            Volatile.Write(ref activityPublisher, publisher);
            foreach (var activity in startupActivities.Values) publisher.Publish(activity);
            startupActivities.Clear();
        }
    }

    /// <summary>发布已确定结果的活动。调用线程只尝试写有界内存队列，不访问出站库或网络。</summary>
    public void PublishActivity(SyslogActivity activity) => Volatile.Read(ref activityPublisher)?.Publish(activity);

    // Api 在迁移之后才装配发布器。只暂存本次启动的固定事件码，保留发生时间供目标生效时间校验。
    private void PublishStartupActivity(SyslogActivity activity)
    {
        lock (startupGate)
        {
            if (activityPublisher is { } publisher) publisher.Publish(activity);
            else startupActivities[activity.EventCode] = activity;
        }
    }

    private void StageActivity(SqliteTransaction tx, SyslogActivity activity)
    {
        if (Volatile.Read(ref activityPublisher) != null)
            pendingActivities.GetOrCreateValue(tx).Add(activity);
    }

    private void CommitWithActivities(SqliteTransaction tx)
    {
        // 提交失败时没有任何事件可以入队；未提交列表随事务释放。队列满仅由缓冲器原子累计缺口。
        tx.Commit();
        if (!pendingActivities.TryGetValue(tx, out var activities)) return;
        pendingActivities.Remove(tx);
        var publisher = Volatile.Read(ref activityPublisher);
        foreach (var activity in activities) publisher?.Publish(activity);
    }

    private static (string App, int Severity)? AuditClassification(string action) => action switch
    {
        "system.initialize" or "user.create" or "user.update" or "user.delete" or "user.reset-password" => ("vpn-admin", 5),
        "group.create" or "group.update" or "group.delete" => ("vpn-policy", 5),
        "mcp.settings.update" => ("vpn-config", 5),
        "mcp.key.create" or "mcp.key.revoke" or "mcp.key.delete" => ("vpn-auth", 5),
        // 仅发送管理事件与可靠审计编号。Key 原文、接入指令和调用报文均不进入 Syslog。
        "mcp.key.connection-instruction" or "mcp.call.inspect" => ("vpn-admin", 5),
        "static-ip.create" or "static-ip.update" or "static-ip.delete" or "static-ip.import" => ("vpn-policy", 5),
        "static-ip.export" => ("vpn-admin", 5),
        "settings.update" or "session.retention.update" or "email.settings.update" or "client.downloads.update"
            or "security.ip_location.update" or "security.password_policy.update" or "management.listener.request"
            or "security.rule.update" or "security.login_rule.update" => ("vpn-config", 5),
        "security.ban.create" => ("vpn-auth", 4),
        "security.ban.release" => ("vpn-auth", 5),
        "email.test.request" or "email.test.accepted" => ("vpn-admin", 5),
        "email.test.retry" or "email.test.failed" or "email.test.unknown" or "email.test.suppressed" => ("vpn-admin", 4),
        "backup.download" or "settings.backup.restore" => ("vpn-backup", 5),
        "certificate.replace" => ("vpn-cert", 5),
        "admin.login" or "admin.logout" or "auth.unlock.expired" => ("vpn-auth", 5),
        // 普通 VPN 凭据失败与成功均按信息级留痕。账号或来源达到锁定阈值时有独立的警告事件。
        "vpn.login" or "vpn.login.denied" => ("vpn-auth", 6),
        "admin.login.denied" or "auth.lock" => ("vpn-auth", 4),
        "session.disconnect.request" or "session.disconnect.confirmed" => ("vpn-session", 5),
        "session.disconnect.failed" or "session.disconnect.unconfirmed" => ("vpn-session", 4),
        "vpn.listener.request" or "vpn.listener.applied" => ("vpn-daemon", 5),
        "vpn.listener.unconfirmed" or "vpn.listener.failed" => ("vpn-daemon", 4),
        "vpn.tun.name.request" or "vpn.tun.name.applied" => ("vpn-tun", 5),
        "vpn.tun.name.unconfirmed" or "vpn.tun.name.failed" => ("vpn-tun", 4),
        "network.apply.requested" or "network.applied" or "network.release.requested" or "network.released" => ("vpn-tun", 5),
        "network.apply.failed" or "network.release.failed" => ("vpn-tun", 3),
        "syslog.enabled" or "syslog.disabled" or "syslog.changed" => ("vpn-syslog", 5),
        "syslog.tls.unverified" => ("vpn-syslog", 4),
        // 测试请求/回执由交互测试直接发送一条合成消息，本地审计不再次投递。
        "syslog.test.request" or "syslog.test.result" => null,
        // 快照读取和文件操作授权仅记本地审计，文件或目录的实际结果由备份服务发布。
        "settings.backup.export" or "backup.schedule.authorize" or "backup.publish.authorize"
            or "backup.prune.authorize" or "backup.remove.authorize" => null,
        _ => null
    };

    private void StageAudit(SqliteTransaction tx, long id, string actor, string action,
        IReadOnlyDictionary<string, string>? fields)
    {
        var kind = AuditClassification(action);
        if (kind == null || Volatile.Read(ref activityPublisher) == null) return;
        var safe = fields == null ? new Dictionary<string, string>() : new Dictionary<string, string>(fields);
        safe["auditId"] = id.ToString(CultureInfo.InvariantCulture);
        if (actor is not ("unknown" or "system") && actor.Length <= 64 &&
            actor.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            safe["actorName"] = actor;
        // 操作者来自此条可靠审计，直接引用已有字段，整个事务内不读取外发配置或查询操作者资料。
        StageActivity(tx, new SyslogActivity(kind.Value.App, action, kind.Value.Severity, safe) { OriginId = id });
    }

    private static Dictionary<string, string> TargetFields(string id) => new() { ["objectId"] = id };

    private static IReadOnlyDictionary<string, string>? AuthSource(string source) =>
        System.Net.IPAddress.TryParse(source, out var ip) ? new Dictionary<string, string> { ["sourceIp"] = ip.ToString() } : null;
}
