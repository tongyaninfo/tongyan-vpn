using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private const long MaxOutboxBytes = 64L * 1024 * 1024;
    private const long ReservedOutboxBytes = 8L * 1024 * 1024;
    private static readonly HashSet<string> SyslogApps = new(StringComparer.Ordinal)
    {
        "vpn-api","vpn-auth","vpn-admin","vpn-policy","vpn-config","vpn-cert","vpn-daemon","vpn-ipc",
        "vpn-protocol","vpn-session","vpn-pool","vpn-tun","vpn-storage","vpn-ui","vpn-syslog","vpn-mail","vpn-backup"
    };
    private static Dictionary<string, string> ProjectFields(SyslogActivity activity)
    {
        var safe = new Dictionary<string, string>(StringComparer.Ordinal);
        if (activity.Fields != null)
        {
            foreach (var (key, value) in activity.Fields)
            {
                if (AllowedSyslogField(activity, key) && value is { Length: > 0 and <= 160 } &&
                    !value.Any(char.IsControl))
                    safe[key] = value;
            }
        }
        return safe;
    }

    private static void CountDrops(SqliteConnection db, SqliteTransaction? tx, int severity, long count) =>
        Run(db, tx, """
            UPDATE syslog_delivery_state SET dropped=json_set(dropped,$p0,json_extract(dropped,$p0)+$p1),
                    drop_since=CASE WHEN enabled THEN coalesce(drop_since,$p2) ELSE NULL END,
                    drop_latest=CASE WHEN enabled THEN $p2 ELSE NULL END,drop_count=CASE WHEN enabled THEN drop_count+$p1 ELSE 0 END
                WHERE id=1
            """, $"$[{severity}]", count, DateTimeOffset.UtcNow.UtcTicks);

    public void RecordSyslogDrops(int severity, long count)
    {
        if (severity is < 0 or > 7 || count <= 0) return;
        using var db = OpenOutbox();
        CountDrops(db, null, severity, count);
    }

    private static void ExpireSyslog(SqliteConnection db, SqliteTransaction tx)
    {
        long cutoff = DateTimeOffset.UtcNow.AddHours(-24).UtcTicks;
        // 多个目的地可同时过期；每次仅处理一批，使另一进程的出站记录能在批次之间入队。
        const string batch = "SELECT id FROM syslog_outbox WHERE occurred_ticks<$p0 ORDER BY occurred_ticks,id LIMIT 512";
        var expired = Rows(db, tx, $"SELECT severity,count(*) FROM syslog_outbox WHERE id IN ({batch}) GROUP BY severity",
            r => (Severity: r.GetInt32(0), Count: r.GetInt64(1)), cutoff);
        if (expired.Count == 0) return;
        foreach (var item in expired) CountDrops(db, tx, item.Severity, item.Count);
        Run(db, tx, $"DELETE FROM syslog_outbox WHERE id IN ({batch})", cutoff);
    }

    public string? QueueSyslog(SyslogActivity activity)
    {
        // 关闭期间在后台仅读配置，侧库缺失也不为这些普通活动创建文件或累计投递故障。
        var target = ReadDeliveryTarget();
        if (!target.Enabled) return null;
        using var db = OpenOutbox(target);
        using var tx = db.BeginTransaction(deferred: false);
        ExpireSyslog(db, tx);
        string? id = EnqueueSyslog(db, tx, activity.OriginId ?? ids.NewId(), activity);
        tx.Commit();
        return id;
    }

    public void QueueSyslogBatch(IReadOnlyList<SyslogActivity> activities)
    {
        if (activities.Count > 64) throw new ArgumentOutOfRangeException(nameof(activities));
        if (activities.Count == 0) return;
        // 安装包清理发生在管理操作中，本机诊断也交给后台，避免请求或写事务等待 stderr。
        if (activities.Any(a => a is { AppName: "vpn-storage", EventCode: "download.cleanup.deferred" }))
        {
            try { Console.Error.WriteLine("vpn-storage download.cleanup.deferred severity=4"); }
            catch (IOException) { /* 本机输出不可写时仍继续处理外发副本。 */ }
        }
        var target = ReadDeliveryTarget();
        if (!target.Enabled) return;
        using var db = OpenOutbox(target);
        using var tx = db.BeginTransaction(deferred: false);
        ExpireSyslog(db, tx);
        foreach (var item in activities)
            EnqueueSyslog(db, tx, item.OriginId ?? ids.NewId(), item);
        tx.Commit();
    }

    private static string? EnqueueSyslog(SqliteConnection db, SqliteTransaction tx, long id, SyslogActivity activity)
    {
        if (!SyslogApps.Contains(activity.AppName) || activity.Severity is < 0 or > 7 ||
            activity.EventCode is not { Length: > 0 and <= 32 } ||
            activity.EventCode.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_')))
            throw new ArgumentException("活动事件代码、级别或模块无效。");
        // 同一个已提交审计的重复投影必须保持同一标识，也不能误记为配额丢弃。
        if (activity.OriginId.HasValue && One(db, tx, "SELECT 1 FROM syslog_outbox WHERE id=$p0", id) != null)
            return id.ToString(CultureInfo.InvariantCulture);
        var destination = Rows(db, tx, "SELECT destination,effective_ticks FROM syslog_delivery_state WHERE enabled=1 AND id=1",
            r => (Key: r.GetString(0), Since: r.GetInt64(1))).SingleOrDefault();
        if (destination.Key == null) return null;
        var now = DateTimeOffset.UtcNow;
        long occurred = Math.Min(activity.OccurredAt.UtcTicks, now.UtcTicks);
        // 内存队列里的旧活动不能由于切换服务器、放宽证书校验或重新启用而流到新目的地。
        if (occurred < destination.Since || occurred < now.AddHours(-24).UtcTicks)
        {
            CountDrops(db, tx, activity.Severity, 1);
            return null;
        }
        var hostname = Environment.MachineName;
        string json = JsonSerializer.Serialize(ProjectFields(activity));
        long bytes = 192 + Encoding.UTF8.GetByteCount(destination.Key) + Encoding.UTF8.GetByteCount(hostname) +
            Encoding.UTF8.GetByteCount(json) + activity.EventCode.Length + activity.AppName.Length;
        long limit = activity.Severity <= 4 ? MaxOutboxBytes : MaxOutboxBytes - ReservedOutboxBytes;
        int written = Run(db, tx, """
            INSERT INTO syslog_outbox(id,destination,occurred_ticks,hostname,process_id,app_name,event_code,severity,fields,size_bytes)
            SELECT $p0,destination,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8 FROM syslog_delivery_state WHERE id=1 AND queued_bytes+$p8<=$p9
            """, id, occurred, hostname, Environment.ProcessId, activity.AppName, activity.EventCode, activity.Severity, json, bytes, limit);
        if (written > 0) return id.ToString(CultureInfo.InvariantCulture);
        CountDrops(db, tx, activity.Severity, 1);
        return null;
    }

    public IReadOnlyList<SyslogEnvelope> ReadSyslogBatch(SyslogSettings settings, int limit = 32)
    {
        if (limit is < 1 or > 256) throw new ArgumentOutOfRangeException(nameof(limit));
        using var db = OpenOutbox();
        PruneSyslogIfExpired(db);
        FlushDropNotice(db, settings);
        using var tx = db.BeginTransaction(deferred: true);
        var batch = Rows(db, tx, """
            SELECT o.id,o.occurred_ticks,o.hostname,o.process_id,o.app_name,o.event_code,o.severity,o.fields
            FROM syslog_outbox o JOIN syslog_delivery_state s ON s.id=1 AND o.destination=s.destination
            WHERE s.enabled=1 AND s.revision=$p0 AND s.destination=$p1 ORDER BY o.occurred_ticks,o.id LIMIT $p2
            """, r =>
        {
            var occurred = new DateTimeOffset(r.GetInt64(1), TimeSpan.Zero);
            var activity = new SyslogActivity(r.GetString(4), r.GetString(5), r.GetInt32(6),
                JsonSerializer.Deserialize<Dictionary<string, string>>(r.GetString(7)))
            { OccurredAt = occurred };
            return new SyslogEnvelope(Key(r, 0), occurred, r.GetString(2), r.GetInt32(3), activity);
        }, settings.Revision, Destination(settings), limit);
        tx.Commit();
        return batch;
    }

    private void FlushDropNotice(SqliteConnection db, SyslogSettings settings)
    {
        const long spaceForNotice = 2048;
        const string pending = """
            SELECT drop_notified,drop_count,drop_since,drop_latest FROM syslog_delivery_state WHERE id=1 AND enabled=1
              AND revision=$p0 AND drop_count>0 AND
              ((drop_notified=0 AND queued_bytes<=$p1) OR (drop_notified=1 AND drop_latest<$p2 AND queued_bytes<=$p3))
            """;
        object[] args = [settings.Revision,MaxOutboxBytes-spaceForNotice,DateTimeOffset.UtcNow.AddMinutes(-1).UtcTicks,
            MaxOutboxBytes-ReservedOutboxBytes-spaceForNotice];
        // 空闲轮询只读，严重度 4 的丢弃通知与恢复摘要均使用真实的累计丢弃事件。
        if (One(db, null, pending, args) == null) return;
        using var tx = db.BeginTransaction(deferred: false);
        var notices = Rows(db, tx, pending, r => (Notified: r.GetBoolean(0), Count: r.GetInt64(1), Since: r.GetInt64(2), Latest: r.GetInt64(3)), args);
        if (notices.Count != 0)
        {
            var item = notices[0];
            var fields = new Dictionary<string, string>
            {
                ["count"] = item.Count.ToString(CultureInfo.InvariantCulture),
                ["startedAt"] = new DateTimeOffset(item.Since, TimeSpan.Zero).ToString("O"),
                ["endedAt"] = new DateTimeOffset(item.Latest, TimeSpan.Zero).ToString("O")
            };
            string code = item.Notified ? "syslog.drops.recovered" : "syslog.dropping";
            if (EnqueueSyslog(db, tx, ids.NewId(), new SyslogActivity("vpn-syslog", code, item.Notified ? 5 : 4, fields)) != null)
                Run(db, tx, item.Notified
                    ? "UPDATE syslog_delivery_state SET drop_notified=0,drop_count=0,drop_since=NULL,drop_latest=NULL WHERE id=1"
                    : "UPDATE syslog_delivery_state SET drop_notified=1 WHERE id=1");
        }
        tx.Commit();
    }

    private static void PruneSyslogIfExpired(SqliteConnection db)
    {
        while (One(db, null, "SELECT 1 FROM syslog_outbox WHERE occurred_ticks<$p0 LIMIT 1",
            DateTimeOffset.UtcNow.AddHours(-24).UtcTicks) != null)
        {
            using var write = db.BeginTransaction(deferred: false);
            ExpireSyslog(db, write);
            write.Commit();
        }
    }

    public void PruneSyslog()
    {
        using var db = OpenOutbox();
        PruneSyslogIfExpired(db);
    }

    public bool CompleteSyslog(SyslogSettings settings, SyslogEnvelope item, string stage)
    {
        using var db = OpenOutbox();
        using var tx = db.BeginTransaction(deferred: false);
        int changed = Run(db, tx, """
            DELETE FROM syslog_outbox WHERE id=$p0 AND destination=$p1 AND EXISTS(
              SELECT 1 FROM syslog_delivery_state WHERE id=1 AND enabled=1 AND revision=$p2 AND destination=$p1)
            """, Id(item.EventId), Destination(settings), settings.Revision);
        if (changed > 0)
        {
            var outage = Rows(db, tx, "SELECT outage_start,failures FROM syslog_delivery_state WHERE id=1 AND outage_start IS NOT NULL",
                r => (Start: r.GetString(0), Count: r.GetInt64(1))).SingleOrDefault();
            string now = Now();
            Run(db, tx, """
                UPDATE syslog_delivery_state SET last_stage=$p0,last_success_utc=$p1,last_error=NULL,failures=0,
                    outage_start=NULL,last_failed_id=NULL WHERE id=1
                """, SafeSyslogCode(stage), now);
            // 先收到业务消息的真实成功结果，再在同一事务中结束故障区间。恢复通知自身不会递归产生恢复通知。
            if (outage.Start != null && item.Activity.EventCode is not ("syslog.recovered" or "syslog.dropping" or "syslog.drops.recovered"))
                EnqueueSyslog(db, tx, ids.NewId(), new SyslogActivity("vpn-syslog", "syslog.recovered", 5,
                    new Dictionary<string, string> { ["startedAt"] = outage.Start, ["endedAt"] = now, ["count"] = outage.Count.ToString(CultureInfo.InvariantCulture) }));
        }
        tx.Commit();
        return changed > 0;
    }
}
