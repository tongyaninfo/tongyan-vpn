using System.Net;
using System.Net.Sockets;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static bool IsUtcMinute(DateTimeOffset value) => value.UtcTicks % TimeSpan.TicksPerMinute == 0;
    private static bool IsIpv4(string? value) => IPAddress.TryParse(value, out var address)
        && address.AddressFamily == AddressFamily.InterNetwork && value == address.ToString();

    private static void AdvanceSessionCutoff(SqliteConnection db, SqliteTransaction tx, DateTimeOffset cutoff)
    {
        // 只淘汰已完整到期的自然分钟。若后台积压，查询和迟到写入也服从已经承诺的水位。
        long minute = cutoff.ToUnixTimeSeconds() - cutoff.Second;
        Run(db, tx, "UPDATE session_audit_retention SET expired_before=$p0 WHERE id=1 AND expired_before<$p0", minute);
    }

    public void WriteSessionAuditBatch(SessionAuditBatch batch)
    {
        if (batch.Sequence < 1 || batch.Resources.Count > 2048)
            throw new ArgumentException("会话审计批次序号或容量无效。", nameof(batch));

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        // 每个会话最多一个未确认批，确认序号与资源累计值在同一事务提交。
        var stored = One(db, tx, """
            SELECT audit_sequence FROM tunnel_history WHERE id=$p0 AND ended_utc IS NULL
                AND audit_state IN ('collecting','partial')
            """, batch.SessionId);
        if (stored is not long previous || previous >= batch.Sequence) return;
        if (batch.Sequence != previous + 1) throw new InvalidOperationException("会话审计批次序号不连续。");
        if (batch.Resources.Count > 0) WriteSessionResources(db, tx, batch);
        Run(db, tx, """
            UPDATE tunnel_history SET audit_sequence=$p0, audit_state=CASE WHEN $p1 THEN 'partial' ELSE audit_state END
            WHERE id=$p2
            """, batch.Sequence, batch.HasGap, batch.SessionId);
        tx.Commit();
    }

    private static void WriteSessionResources(SqliteConnection db, SqliteTransaction tx, SessionAuditBatch batch)
    {
        long expiredBefore = ExpiredBefore(db, tx);
        using var insert = Cmd(db, tx, """
            INSERT INTO session_resources(session_id,minute_utc,target_ip,first_ticks,last_ticks,packets,bytes)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6)
            ON CONFLICT(session_id,minute_utc,target_ip) DO UPDATE SET
                first_ticks=min(first_ticks,excluded.first_ticks), last_ticks=max(last_ticks,excluded.last_ticks),
                packets=packets+excluded.packets, bytes=bytes+excluded.bytes
            """, batch.SessionId, 0L, "", 0L, 0L, 0L, 0L);
        insert.Prepare();
        foreach (var row in batch.Resources)
        {
            if (row.SessionId != batch.SessionId || !IsUtcMinute(row.MinuteUtc) || row.FirstSeenUtc < row.MinuteUtc ||
                row.LastSeenUtc < row.FirstSeenUtc || row.LastSeenUtc.UtcTicks - row.MinuteUtc.UtcTicks >= TimeSpan.TicksPerMinute ||
                row.Packets < 1 || row.Bytes < 1 || !IsIpv4(row.TargetIp))
                throw new ArgumentException("会话审计片段归属、分钟边界或字段无效。", nameof(batch));
            if (row.MinuteUtc.ToUnixTimeSeconds() < expiredBefore) continue;
            insert.Parameters[1].Value = row.MinuteUtc.ToUnixTimeSeconds();
            insert.Parameters[2].Value = row.TargetIp;
            insert.Parameters[3].Value = row.FirstSeenUtc.UtcTicks;
            insert.Parameters[4].Value = row.LastSeenUtc.UtcTicks;
            insert.Parameters[5].Value = row.Packets;
            insert.Parameters[6].Value = row.Bytes;
            insert.ExecuteNonQuery();
        }
    }

    private static void CheckRetentionDays(int days)
    {
        if (days is < 1 or > 3650) throw StoreFault.Invalid("会话审计保留期限须为 1 至 3650 天。");
    }

    private static SessionAuditRetention ReadSessionRetention(SqliteConnection db, SqliteTransaction? tx, int fallbackDays) =>
        Rows(db, tx, "SELECT coalesce(days,$p0),revision FROM session_audit_retention WHERE id=1",
            r => new SessionAuditRetention(r.GetInt32(0), r.GetInt32(1)), fallbackDays).Single();

    public SessionAuditRetention GetSessionAuditRetention(int fallbackDays)
    {
        CheckRetentionDays(fallbackDays);
        using var db = Open();
        return ReadSessionRetention(db, null, fallbackDays);
    }

    public SessionAuditRetention SaveSessionAuditRetention(SessionAuditRetentionRequest input, int fallbackDays, string actor, string cookie)
    {
        CheckRetentionDays(input.Days);
        CheckRetentionDays(fallbackDays);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, "vpn_session_retention_set");
        var previous = ReadSessionRetention(db, tx, fallbackDays);
        if (previous.Revision != input.Revision) throw StoreFault.Conflict("会话审计保留期限已变更，请刷新后重试。");
        if (input.Days == previous.Days) return previous;
        if (input.Days < previous.Days && !input.Confirmed) throw StoreFault.Invalid("缩短会话审计保留期限须二次确认。");
        var saved = new SessionAuditRetention(input.Days, checked(previous.Revision + 1));
        Run(db, tx, "UPDATE session_audit_retention SET days=$p0, revision=$p1 WHERE id=1", saved.Days, saved.Revision);
        if (saved.Days < previous.Days) AdvanceSessionCutoff(db, tx, DateTimeOffset.UtcNow.AddDays(-saved.Days));
        Audit(db, tx, actor, "session.retention.update",
            FormattableString.Invariant($"previousDays={previous.Days} days={saved.Days} revision={saved.Revision}"));
        CommitWithActivities(tx);
        return saved;
    }
}
