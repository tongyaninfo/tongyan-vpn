using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private const string EmailColumns = "id,kind,status,recipient,subject,event_count,attempts,occurred,sent,error,audit_id";
    private static DateTimeOffset EmailTime(SqliteDataReader r, int index) => new(r.GetInt64(index), TimeSpan.Zero);
    private static EmailMessageRow EmailRow(SqliteDataReader r) =>
        new(Key(r,0),r.GetString(1),r.GetString(2),r.GetString(3),r.GetString(4),r.GetInt32(5),r.GetInt32(6),
            EmailTime(r,7),r.IsDBNull(8) ? null : EmailTime(r,8),r.IsDBNull(9) ? null : r.GetString(9),Key(r,10));
    private static EmailMessageDetail ReadEmailDetail(SqliteConnection db, SqliteTransaction? tx, long id) =>
        Rows(db, tx, $"SELECT {EmailColumns},context,prefix,html,plain FROM email_messages WHERE id=$p0",
            r => new EmailMessageDetail(EmailRow(r),JsonSerializer.Deserialize<EmailEventContext>(r.GetString(11))!,
                r.GetString(12),r.IsDBNull(13) ? null : r.GetString(13),r.IsDBNull(14) ? null : r.GetString(14)), id)
            .SingleOrDefault() ?? throw StoreFault.Missing();

    public EmailMessageDetail GetEmailMessage(string id)
    {
        using var db = Open();
        return ReadEmailDetail(db, null, Id(id));
    }

    public Page<EmailMessageRow> ListEmailMessages(int page = 1, int pageSize = 50, string? kind = null, string? status = null,
        string? recipient = null, DateTimeOffset? from = null, DateTimeOffset? to = null)
    {
        var slice = Slice(page, pageSize);
        if ((kind != null && !EmailTitles.ContainsKey(kind)) || status is not
            (null or "pending" or "sending" or "retry" or "accepted" or "failed" or "unknown" or "suppressed") ||
            (from.HasValue && to.HasValue && from >= to))
            throw StoreFault.Invalid("邮件筛选条件无效。");
        if (!string.IsNullOrWhiteSpace(recipient)) recipient = NormalizeEmail(recipient);
        else recipient = null;
        var filters = new List<string>();
        var values = new List<object?>();
        void Filter(string column, string op, object? value)
        {
            if (value == null) return;
            filters.Add($"{column}{op}$p{values.Count}");
            values.Add(value);
        }
        Filter("kind","=",kind); Filter("status","=",status); Filter("recipient","=",recipient);
        Filter("occurred",">=",from?.UtcTicks); Filter("occurred","<",to?.UtcTicks);
        var where = filters.Count == 0 ? "" : " WHERE " + string.Join(" AND ", filters);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        var count = (long)One(db, tx, "SELECT count(*) FROM email_messages" + where, values.ToArray())!;
        var sql = $"SELECT {EmailColumns} FROM email_messages{where} ORDER BY occurred DESC,id DESC LIMIT $p{values.Count} OFFSET $p{values.Count+1}";
        values.Add(slice.Limit); values.Add(slice.Offset);
        return new(Rows(db,tx,sql,EmailRow,values.ToArray()),count,page,pageSize);
    }

    // 个人通知始终核对账号与现用邮箱。含口令时额外核对授权修订和保存时的账号状态。
    private static bool CurrentUserRecipient(SqliteConnection db, SqliteTransaction tx, long id) =>
        One(db, tx, """
            SELECT 1 FROM email_messages m WHERE m.id=$p0 AND
            (kind NOT IN ('userCreated','userUpdated') OR EXISTS (
                SELECT 1 FROM users u WHERE u.id=CAST(json_extract(context,'$.UserId') AS INTEGER)
                AND u.email=m.recipient COLLATE BINARY
                AND (coalesce(json_extract(context,'$.IncludesNewPassword'),0)=0 OR
                    (u.enabled=json_extract(context,'$.UserEnabled') AND u.vpn_auth_revision=json_extract(context,'$.UserRevision')))))
            """,id) != null;

    public EmailDeliveryJob? ClaimEmail(string? id = null, Action<long>? onSuppressed = null)
    {
        long? target = id == null ? null : Id(id);
        var now = DateTimeOffset.UtcNow.UtcTicks;
        using var db = Open();
        // 无待发邮件时不占 SQLite 写锁，降低空闲轮询对两个认证入口的影响。
        const string match = "status IN ('pending','retry') AND due<=$p0";
        var targetWhere = target.HasValue ? " AND id=$p1" : "";
        if (One(db, null, "SELECT 1 FROM email_messages WHERE " + match + targetWhere + " LIMIT 1",
            target.HasValue ? [now,target] : [now]) == null) return null;
        using var tx = db.BeginTransaction(deferred: false);
        var settings = ReadEmailSettings(db,tx);
        var usage = Rows(db,tx, """
            SELECT count(*),count(*) FILTER(WHERE priority=0) FROM email_attempts WHERE started>$p0
            """, r => (All: r.GetInt32(0), Regular: r.GetInt32(1)), now - TimeSpan.TicksPerHour).Single();
        int regularLimit = settings.HourlyLimit - Math.Max(1, settings.HourlyLimit / 5);
        if (usage.All >= settings.HourlyLimit) return null;
        var priorityWhere = usage.Regular >= regularLimit ? " AND kind IN ('lock','unlock')" : "";
        var selected = One(db, tx, "SELECT id FROM email_messages WHERE " + match + targetWhere + priorityWhere +
            " ORDER BY CASE WHEN kind IN ('lock','unlock') THEN 0 WHEN kind='test' THEN 1 ELSE 2 END,due,id LIMIT 1",
            target.HasValue ? [now,target] : [now]);
        if (selected is not long next) return null;
        var detail = ReadEmailDetail(db,tx,next);
        var row = detail.Record;
        bool eligible = SmtpConfigured(settings) && (row.Kind is "userCreated" or "userUpdated" ||
            (settings.Recipients.Contains(row.Recipient,StringComparer.OrdinalIgnoreCase) &&
             (row.Kind == "test" || EmailRuleEnabled(settings,row.Kind,detail.Context))));
        bool currentUser = row.Kind is not ("userCreated" or "userUpdated") || CurrentUserRecipient(db,tx,next);
        if (!eligible || !currentUser)
        {
            UpdateEmailOutcome(db,tx,"UPDATE email_messages SET status='suppressed',error=$p1 WHERE id=$p0",next,
                !currentUser ? "EMAIL_USER_CHANGED" : "EMAIL_CONFIG_CHANGED");
            CommitWithActivities(tx);
            // 状态已提交，工作线程现在可以立即清除这条邮件的内存口令。
            onSuppressed?.Invoke(next);
            return null;
        }
        var attempt = row.Attempts + 1;
        Run(db,tx,"UPDATE email_messages SET status='sending',attempts=$p0,claimed=$p1,transport=0,revision=$p2 WHERE id=$p3",
            attempt, now, settings.Revision, next);
        Run(db,tx,"INSERT INTO email_attempts VALUES($p0,$p1,$p2,$p3)",next,attempt,now,row.Kind is "lock" or "unlock");
        tx.Commit();
        return new(detail with { Record = row with { Attempts = attempt, Status = "sending" } }, settings, attempt);
    }

    public bool SaveEmailSnapshot(string id, int attempt, string subject, string html, string plainText)
    {
        // 最多 256 个组名及 12 组下载地址和文件名；HTML 实体转义还会增加链接长度。
        if (subject.Length is 0 or > 300 || subject.Any(char.IsControl) || html.Length is 0 or > 262144 || plainText.Length is 0 or > 65536)
            throw StoreFault.Invalid("邮件渲染快照无效。");
        using var db = Open();
        // 重试沿用首次渲染的主题和正文。
        return Run(db,null,"""
            UPDATE email_messages SET subject=CASE WHEN html IS NULL THEN $p0 ELSE subject END,
                html=coalesce(html,$p1),plain=coalesce(plain,$p2)
            WHERE id=$p3 AND attempts=$p4 AND status='sending' AND transport=0
            """,subject,html,plainText,Id(id),attempt) == 1;
    }

    public bool BeginEmailTransport(string id, int attempt)
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        int revision = ReadEmailSettings(db,tx).Revision;
        long key = Id(id);
        if (!CurrentUserRecipient(db,tx,key))
        {
            UpdateEmailOutcome(db,tx,"""
                UPDATE email_messages SET status='suppressed',error='EMAIL_USER_CHANGED'
                WHERE id=$p0 AND attempts=$p1 AND status='sending' AND transport=0
                """,key,attempt);
            CommitWithActivities(tx);
            return false;
        }
        var changed = Run(db,tx,"""
            UPDATE email_messages SET transport=1 WHERE id=$p0 AND attempts=$p1 AND status='sending' AND transport=0
                AND html IS NOT NULL AND revision=$p2
            """,key,attempt,revision);
        if (changed == 0)
            UpdateEmailOutcome(db,tx,"""
                UPDATE email_messages SET status='retry',due=$p0,error='EMAIL_CONFIG_CHANGED'
                WHERE id=$p1 AND attempts=$p2 AND status='sending' AND transport=0 AND revision<>$p3
                """,DateTimeOffset.UtcNow.UtcTicks,key,attempt,revision);
        CommitWithActivities(tx);
        return changed == 1;
    }

    public void FinishEmail(string id, int attempt, string outcome, string? errorCode = null)
    {
        if (outcome is not ("accepted" or "retry" or "failed" or "unknown") || attempt < 1)
            throw new ArgumentException("邮件投递结果无效。",nameof(outcome));
        var now = DateTimeOffset.UtcNow.UtcTicks;
        if (outcome == "retry" && attempt >= 4) outcome = "failed";
        var due = now + TimeSpan.FromMinutes(attempt == 1 ? 1 : attempt == 2 ? 5 : 30).Ticks;
        var safeCode = outcome == "accepted" ? null : SafeSyslogCode(errorCode);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        long key = Id(id);
        UpdateEmailOutcome(db,tx,"""
            UPDATE email_messages SET
                status=CASE WHEN $p0='retry' AND error='EMAIL_BACKUP_RESTORED' THEN 'suppressed' ELSE $p0 END,
                error=CASE WHEN $p0='retry' AND error='EMAIL_BACKUP_RESTORED' THEN 'EMAIL_CONFIG_CHANGED' ELSE $p1 END,
                due=$p2,sent=$p3 WHERE id=$p4 AND status='sending' AND attempts=$p5
                AND ($p0 NOT IN ('accepted','unknown') OR transport=1)
            """,outcome,safeCode,due,outcome == "accepted" ? now : null,key,attempt);
        CommitWithActivities(tx);
    }

    // 单封邮件按主键更新，重试和迟到的 SMTP 回执均以实际写入的状态为准。
    private void UpdateEmailOutcome(SqliteConnection db, SqliteTransaction tx, string sql, params object?[] values)
    {
        var updated = Rows(db, tx, sql + " RETURNING id,kind,status,error", r =>
            (Id: Key(r,0), Test: r.GetString(1) == "test", Status: r.GetString(2), Error: r.IsDBNull(3) ? null : r.GetString(3)), values);
        foreach (var row in updated)
        {
            var fields = TargetFields(row.Id);
            if (row.Error != null) fields["reasonCode"] = row.Error switch
            {
                "EMAIL_USER_CHANGED" or "EMAIL_CONFIG_CHANGED" or "EMAIL_WORKER_INTERRUPTED" or "EMAIL_PASSWORD_UNAVAILABLE" or
                "SMTP_TLS_REQUIRED" or "SMTP_JOB_CHANGED" or "SMTP_TEMPORARY_REJECTION" or "SMTP_REJECTED" or
                "SMTP_PRIVATE_RELAY_REQUIRED" or "SMTP_AUTH_FAILED" or "SMTP_TLS_FAILED" or "SMTP_ACK_UNKNOWN" or
                "SMTP_CONNECTION_FAILED" or "SMTP_CONFIG_CHANGED" or "SMTP_CONFIG_INVALID" => row.Error,
                _ => "EMAIL_DELIVERY_ERROR"
            };
            if (row.Test)
                Audit(db, tx, "system", "email.test." + row.Status, row.Id, fields);
            else
            {
                int severity = row.Status switch { "accepted" or "suppressed" => 6, "failed" => 3, _ => 4 };
                StageActivity(tx, new("vpn-mail", "mail.delivery." + row.Status, severity, fields));
            }
        }
    }

    // 配置变更可能取消许多待发通知，仅提交实际受影响行数，不枚举邮件或其收件人。
    private void StageSuppressedMail(SqliteTransaction tx, int count, string reason)
    {
        if (count > 0) StageActivity(tx, new("vpn-mail", "mail.queue.suppressed", 6,
            new Dictionary<string,string> { ["count"] = count.ToString(CultureInfo.InvariantCulture), ["reasonCode"] = reason }));
    }

    public void MaintainEmail()
    {
        var utc = DateTimeOffset.UtcNow;
        var now = utc.UtcTicks;
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        // 网络发送已开始时，进程中断无法判断收方是否接受。按测试/普通 × 三种结果汇总，最多产生六条副本。
        const string interruptedState = "CASE WHEN transport=1 THEN 'unknown' WHEN attempts>=4 THEN 'failed' ELSE 'retry' END";
        long expired = now - TimeSpan.FromMinutes(3).Ticks;
        var interrupted = Rows(db, tx, $"""
            SELECT kind='test', {interruptedState}, count(*), min(id) FROM email_messages
            WHERE status='sending' AND claimed<$p0 GROUP BY 1,2
            """, r => (Test: r.GetBoolean(0), Status: r.GetString(1), Count: r.GetInt64(2), Id: Key(r,3)), expired);
        if (interrupted.Count != 0)
        {
            Run(db,tx,$"""
                UPDATE email_messages SET status={interruptedState},due=$p0,error='EMAIL_WORKER_INTERRUPTED'
                WHERE status='sending' AND claimed<$p1
                """,now,expired);
            foreach (var row in interrupted)
            {
                var fields = new Dictionary<string,string> {
                    ["count"] = row.Count.ToString(CultureInfo.InvariantCulture), ["reasonCode"] = "EMAIL_WORKER_INTERRUPTED" };
                if (row.Count == 1) fields["objectId"] = row.Id;
                StageActivity(tx, row.Test
                    ? new("vpn-admin", "email.test." + row.Status, 4, fields)
                    : new("vpn-mail", "mail.delivery." + row.Status, row.Status == "failed" ? 3 : 4, fields));
            }
        }
        Run(db,tx,"DELETE FROM email_windows WHERE key IN (SELECT key FROM email_windows WHERE until_tick<=$p0 LIMIT 2048)",now);
        Run(db,tx,"DELETE FROM email_attempts WHERE rowid IN (SELECT rowid FROM email_attempts WHERE started<=$p0 LIMIT 4096)",now-TimeSpan.TicksPerHour);
        Run(db,tx,"DELETE FROM email_messages WHERE id IN (SELECT id FROM email_messages WHERE occurred<$p0 AND status<>'sending' LIMIT 512)",
            now-TimeSpan.FromDays(90).Ticks);
        // 每分钟复用认证层的清理事务；同一把锁无论由下一次登录或后台清理释放，只产生一个事件。
        PruneAuthFailures(db, tx, utc.ToString("O"), 512);
        CommitWithActivities(tx);
    }
}
