using System.Collections.Frozen;
using System.Globalization;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private const int SecurityHistoryDays = 30;

    public string NewSecurityEventId() => ids.NewId().ToString(CultureInfo.InvariantCulture);

    private static SecurityRule ReadSecurityRule(SqliteDataReader row) =>
        new(row.GetInt32(0), row.GetInt32(1), row.GetInt32(2));

    private static (SecurityRule Rule, long BanGeneration, long ExpiredBefore) ReadSecuritySettings(
        SqliteConnection db, SqliteTransaction? tx) => Rows(db, tx, """
            SELECT window_seconds,threshold,revision,ban_generation,expired_before_ticks FROM security_state WHERE id=1
            """, row => (ReadSecurityRule(row), row.GetInt64(3), row.GetInt64(4))).Single();

    public SecurityRule GetSecurityRule()
    {
        using var db = Open();
        return ReadSecuritySettings(db, null).Rule;
    }

    public (int RuleRevision, long BanGeneration) ReadSecurityVersion()
    {
        using var db = Open();
        var settings = ReadSecuritySettings(db, null);
        return (settings.Rule.Revision, settings.BanGeneration);
    }

    public SecurityState ReadSecurityState()
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        var settings = ReadSecuritySettings(db, tx);
        var active = Rows(db, tx, "SELECT source_ip,id FROM security_bans WHERE released_ticks IS NULL",
            row => (Ip: row.GetString(0), Id: Key(row, 1)));
        var released = Rows(db, tx, """
            SELECT b.source_ip,b.id FROM security_bans b
            JOIN (SELECT source_ip,max(released_generation) AS generation FROM security_bans
                  WHERE released_generation IS NOT NULL GROUP BY source_ip) latest
            ON b.source_ip=latest.source_ip AND b.released_generation=latest.generation
            """, row => (Ip: row.GetString(0), Id: Key(row, 1)));
        tx.Commit();
        return new(settings.Rule, settings.BanGeneration,
            active.ToFrozenDictionary(item => item.Ip, item => item.Id, StringComparer.Ordinal),
            released.ToFrozenDictionary(item => item.Ip, item => item.Id, StringComparer.Ordinal));
    }

    public SecurityRule SaveSecurityRule(SecurityRule input, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        if (input.WindowSeconds is < 1 or > SecurityRule.MaxWindowSeconds ||
            input.Threshold is < 1 or > SecurityRule.MaxThreshold || input.Revision < 1)
            throw StoreFault.Invalid("自动封禁窗口须为 1 至 3600 秒，异常次数须为 1 至 1000 次，且配置版本须有效。");
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        var current = ReadSecuritySettings(db, tx).Rule;
        if (current.Revision != input.Revision)
            throw StoreFault.Conflict("自动封禁规则已变更，请刷新后重试。");
        if (current == input)
        {
            tx.Commit();
            return current;
        }
        var result = input with { Revision = checked(current.Revision + 1) };
        Run(db, tx, "UPDATE security_state SET window_seconds=$p0,threshold=$p1,revision=$p2 WHERE id=1",
            result.WindowSeconds, result.Threshold, result.Revision);
        Audit(db, tx, actor, "security.rule.update", FormattableString.Invariant(
            $"revision={result.Revision} windowSeconds={result.WindowSeconds} threshold={result.Threshold}"),
            new Dictionary<string, string> { ["revision"] = result.Revision.ToString(CultureInfo.InvariantCulture) });
        CommitWithActivities(tx);
        return result;
    }

    public long ReleaseSecurityBan(string id, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        long banId = Id(id);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        string? source = (string?)One(db, tx, "SELECT source_ip FROM security_bans WHERE id=$p0 AND released_ticks IS NULL", banId);
        if (source == null)
            throw StoreFault.Conflict("该封禁已解除或已变更，请刷新后重试。");
        // 管理请求只授权解除这一个 ID。来源后来再次被封禁时也不能由旧请求解除。
        long generation = AdvanceBanGeneration(db, tx);
        Run(db, tx, "UPDATE security_bans SET released_ticks=$p0,released_generation=$p1 WHERE id=$p2",
            DateTimeOffset.UtcNow.UtcTicks, generation, banId);
        Audit(db, tx, actor, "security.ban.release", FormattableString.Invariant($"banId={banId} sourceIp={source}"),
            new Dictionary<string, string> { ["objectId"] = banId.ToString(CultureInfo.InvariantCulture), ["sourceIp"] = source });
        CommitWithActivities(tx);
        return generation;
    }

    private static long AdvanceBanGeneration(SqliteConnection db, SqliteTransaction tx) => (long)One(db, tx,
        "UPDATE security_state SET ban_generation=ban_generation+1 WHERE id=1 RETURNING ban_generation")!;

    public bool WriteSecurityEvents(IReadOnlyList<SecurityEventInput> events, DateTimeOffset now)
    {
        if (events.Count == 0) return false;
        using var db = Open();
        // 异常批次可用原 ID 短暂重试。避免后台竞争主库写锁时长时间阻塞后续安全事件。
        db.DefaultTimeout = 1;
        using var tx = db.BeginTransaction(deferred: false);
        var settings = ReadSecuritySettings(db, tx);
        var rule = settings.Rule;
        long retentionCutoff = Math.Max(settings.ExpiredBefore, SecurityHistoryCutoff(now));
        long windowCutoff = Math.Max(retentionCutoff, now.AddSeconds(-rule.WindowSeconds).UtcTicks);
        bool banned = false;
        foreach (var input in events)
        {
            var item = input.Event;
            long occurred = item.OccurredAt.UtcTicks;
            if (occurred <= retentionCutoff) continue;
            long id = Id(item.Id);
            string? source = SecurityIpAddress.TryNormalize(item.SourceIp, out var normalized) ? normalized : null;
            long? generation = input.ReleaseGeneration == null ? null : Id(input.ReleaseGeneration);
            // 采集时固定规则版本与解封世代。迟到事件可以入历史，但不能越过当前规则或新解封的窗口。
            bool eligible = item.CountsForBan && SecurityReasons.IsCountable(item.ReasonCode) && source != null &&
                input.RuleRevision == rule.Revision && occurred > windowCutoff && occurred <= now.UtcTicks &&
                IsSecuritySourceEligible(db, tx, source, generation);
            int inserted = Run(db, tx, """
                INSERT INTO security_events VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7) ON CONFLICT(id) DO NOTHING
                """, id, occurred, source, item.Entry, item.ReasonCode, item.RequestTarget, eligible, generation);
            if (inserted == 0 || !eligible) continue;

            int count = checked((int)(long)One(db, tx, """
                SELECT count(*) FROM security_events
                WHERE source_ip=$p0 AND release_generation IS $p1 AND counts_for_ban=1 AND occurred_ticks>$p2 AND occurred_ticks<=$p3
                """, source, generation, windowCutoff, now.UtcTicks)!);
            if (count < rule.Threshold) continue;

            long banId = ids.NewId();
            Run(db, tx, """
                INSERT INTO security_bans(id,source_ip,banned_ticks,trigger_count,trigger_event_id) VALUES($p0,$p1,$p2,$p3,$p4)
                """, banId, source, now.UtcTicks, count, id);
            Audit(db, tx, "system", "security.ban.create", FormattableString.Invariant(
                $"banId={banId} sourceIp={source} eventId={id} count={count} revision={rule.Revision}"),
                new Dictionary<string, string> { ["objectId"] = banId.ToString(CultureInfo.InvariantCulture), ["sourceIp"] = source! });
            banned = true;
        }
        if (banned) AdvanceBanGeneration(db, tx);
        CommitWithActivities(tx);
        return banned;
    }

    private static bool IsSecuritySourceEligible(SqliteConnection db, SqliteTransaction tx, string source, long? generation)
    {
        if (One(db, tx, "SELECT 1 FROM security_bans WHERE source_ip=$p0 AND released_ticks IS NULL", source) != null)
            return false;
        long? current = (long?)One(db, tx, """
            SELECT id FROM security_bans WHERE source_ip=$p0 AND released_generation IS NOT NULL
            ORDER BY released_generation DESC LIMIT 1
            """, source);
        return generation == current;
    }

    public Page<SecurityEvent> ListSecurityEvents(string? sourceIp, int page, int pageSize)
    {
        string? source = ValidateSecurityIpFilter(sourceIp);
        var (limit, offset) = Slice(page, pageSize);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        long cutoff = Math.Max(ReadSecuritySettings(db, tx).ExpiredBefore, SecurityHistoryCutoff(DateTimeOffset.UtcNow));
        var filter = source == null ? "occurred_ticks>$p0" : "occurred_ticks>$p0 AND source_ip=$p1";
        long total = (long)One(db, tx, $"SELECT count(*) FROM security_events WHERE {filter}", cutoff, source)!;
        var items = Rows(db, tx, $"""
            SELECT id,occurred_ticks,source_ip,entry,reason_code,request_target,counts_for_ban
            FROM security_events WHERE {filter} ORDER BY occurred_ticks DESC,id DESC LIMIT $p2 OFFSET $p3
            """, row => new SecurityEvent(Key(row, 0), new(row.GetInt64(1), TimeSpan.Zero),
                row.IsDBNull(2) ? null : row.GetString(2), row.GetString(3), row.GetString(4),
                row.IsDBNull(5) ? null : row.GetString(5), row.GetBoolean(6)), cutoff, source, limit, offset);
        tx.Commit();
        return new(items, total, page, pageSize);
    }

    public Page<SecurityBan> ListSecurityBans(string? sourceIp, int page, int pageSize)
    {
        string? source = ValidateSecurityIpFilter(sourceIp);
        var (limit, offset) = Slice(page, pageSize);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        var filter = source == null ? "released_ticks IS NULL" : "released_ticks IS NULL AND source_ip=$p0";
        long total = (long)One(db, tx, $"SELECT count(*) FROM security_bans WHERE {filter}", source)!;
        var items = Rows(db, tx, $"""
            SELECT id,source_ip,banned_ticks,trigger_count,trigger_event_id
            FROM security_bans WHERE {filter} ORDER BY banned_ticks DESC,id DESC LIMIT $p1 OFFSET $p2
            """, row => new SecurityBan(Key(row, 0), row.GetString(1), new(row.GetInt64(2), TimeSpan.Zero),
            row.GetInt32(3), Key(row, 4)), source, limit, offset);
        tx.Commit();
        return new(items, total, page, pageSize);
    }

    private static string? ValidateSecurityIpFilter(string? filter)
    {
        if (string.IsNullOrEmpty(filter)) return null;
        return SecurityIpAddress.TryNormalize(filter, out var normalized) ? normalized :
            throw StoreFault.Invalid("请输入完整的 IPv4 或 IPv6 地址。");
    }

    private static long SecurityHistoryCutoff(DateTimeOffset now) => now.AddDays(-SecurityHistoryDays).UtcTicks;

    private static (int Events, int ReleasedBans, int ArchivedEvidence) PruneSecurity(
        SqliteConnection db, SqliteTransaction tx, DateTimeOffset now, int batchSize)
    {
        // 清理水位只前进。重复上报已删除的事件也不能让历史或窗口计数重新出现。
        long cutoff = (long)One(db, tx, """
            UPDATE security_state SET expired_before_ticks=max(expired_before_ticks,$p0) WHERE id=1 RETURNING expired_before_ticks
            """, SecurityHistoryCutoff(now))!;
        int events = Run(db, tx, """
            DELETE FROM security_events WHERE id IN (
                SELECT e.id FROM security_events e WHERE e.occurred_ticks<=$p0 AND NOT EXISTS (
                    SELECT 1 FROM security_bans b WHERE b.trigger_event_id=e.id AND b.released_ticks IS NULL)
                ORDER BY e.occurred_ticks LIMIT $p1)
            """, cutoff, batchSize);
        // 活跃封禁需要触发证据。证据不出现在过期历史里，请求目标仍按事件留存期限清空。
        int archived = Run(db, tx, """
            UPDATE security_events SET request_target=NULL WHERE id IN (
                SELECT e.id FROM security_events e WHERE e.occurred_ticks<=$p0 AND e.request_target IS NOT NULL AND EXISTS (
                    SELECT 1 FROM security_bans b WHERE b.trigger_event_id=e.id AND b.released_ticks IS NULL)
                ORDER BY e.occurred_ticks LIMIT $p1)
            """, cutoff, batchSize);
        int released = Run(db, tx, """
            DELETE FROM security_bans WHERE id IN (
                SELECT id FROM security_bans WHERE released_ticks<=$p0 ORDER BY released_ticks LIMIT $p1)
            """, cutoff, batchSize);
        if (released != 0) AdvanceBanGeneration(db, tx);
        return (events, released, archived);
    }
}
