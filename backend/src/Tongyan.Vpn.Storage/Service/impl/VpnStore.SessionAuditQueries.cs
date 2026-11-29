using System.Globalization;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private sealed class AuditQuery(SessionAuditFilter filter, long expiredBefore)
    {
        private readonly List<object?> arguments = [];
        private string Bind(object value)
        {
            string name = "$p" + arguments.Count.ToString(CultureInfo.InvariantCulture);
            arguments.Add(value);
            return name;
        }

        public object?[] Arguments => arguments.ToArray();
        public string PageClause(int page, int size)
        {
            var (limit, offset) = Slice(page, size);
            return $" LIMIT {Bind(limit)} OFFSET {Bind(offset)}";
        }

        public string Resources()
        {
            var terms = new List<string> { $"r.minute_utc >= {Bind(Math.Max(expiredBefore, filter.From?.ToUnixTimeSeconds() ?? long.MinValue))}" };
            if (filter.To is { } to) terms.Add($"r.minute_utc < {Bind(to.ToUnixTimeSeconds())}");
            if (filter.TargetIp != null) terms.Add($"r.target_ip = {Bind(filter.TargetIp)}");
            return string.Join(" AND ", terms);
        }

        public string SessionId(string sessionId) => $"h.id={Bind(sessionId)}";

        public string Sessions(string resources)
        {
            var terms = new List<string>();
            if (filter.UserId != null) terms.Add($"h.user_id={Bind(filter.UserId)}");
            if (filter.Username != null) terms.Add($"instr(lower(h.username), lower({Bind(filter.Username)}))>0");
            if (filter.GroupName != null) terms.Add($"h.group_name={Bind(filter.GroupName)} COLLATE NOCASE");
            if (filter.RemoteAddress != null) terms.Add($"h.remote_address={Bind(filter.RemoteAddress)}");
            // 存量时间含 Z 和 +00:00 两种 UTC 后缀。使用固定长度前缀界定右开区间。
            if (filter.To is { } to) terms.Add($"h.started_utc < {Bind(UtcPrefix(to))}");
            long visibleStart = Math.Max(expiredBefore, filter.From?.ToUnixTimeSeconds() ?? long.MinValue);
            terms.Add($"(h.ended_utc IS NULL OR h.ended_utc >= {Bind(UtcPrefix(DateTimeOffset.FromUnixTimeSeconds(visibleStart)))})");
            if (filter.TargetIp != null)
                terms.Add($"EXISTS (SELECT 1 FROM session_resources r WHERE r.session_id=h.id AND {resources})");
            return string.Join(" AND ", terms);
        }

        private static string UtcPrefix(DateTimeOffset time) =>
            time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff", CultureInfo.InvariantCulture);
    }

    private static void ValidateFilter(SessionAuditFilter filter)
    {
        if (filter.UserId != null) _ = Id(filter.UserId);
        if (filter.RemoteAddress != null && !IsIpv4(filter.RemoteAddress) || filter.TargetIp != null && !IsIpv4(filter.TargetIp))
            throw StoreFault.Invalid("来源与目标 IP 须为点分十进制 IPv4 地址。");
        if (filter.Username is { } name && (name.Length is 0 or > 64 || name.Any(char.IsControl)) ||
            filter.GroupName is { } group && (group.Length is 0 or > 64 || group.Any(char.IsControl)))
            throw StoreFault.Invalid("账号或组筛选条件无效。");
        if (filter.From is { } from && !IsUtcMinute(from) || filter.To is { } to && !IsUtcMinute(to) || filter.From >= filter.To)
            throw StoreFault.Invalid("起止时间须按分钟对齐，结束时间须晚于开始时间。");
    }

    private static long ExpiredBefore(SqliteConnection db, SqliteTransaction tx) =>
        (long)One(db, tx, "SELECT expired_before FROM session_audit_retention WHERE id=1")!;

    private static string SessionColumns(string resources) => $"""
        h.id,h.user_id,h.username,h.policy_group_id,h.group_name,h.address,h.remote_address,h.started_utc,h.ended_utc,
        h.reason,h.rx,h.tx,h.audit_state, CASE WHEN h.audit_state<>'uncollected' THEN
        (SELECT count(DISTINCT r.target_ip) FROM session_resources r WHERE r.session_id=h.id AND {resources}) END
        """;

    private static SessionAuditEntry ReadAuditEntry(SqliteDataReader row, DateTimeOffset retainedFrom, DateTimeOffset now)
    {
        var started = row.GetDateTimeOffset(7);
        DateTimeOffset? ended = row.IsDBNull(8) ? null : row.GetDateTimeOffset(8);
        bool partial = row.GetString(12) == "partial";
        // 缺口只能定位到对应会话；不虚构丢包的具体时刻或目标。
        var gapStart = started > retainedFrom ? started : retainedFrom;
        var gapEnd = ended ?? now;
        return new(row.GetString(0), row.GetString(1), row.GetString(2), row.IsDBNull(3) ? null : Key(row, 3),
            row.GetString(4), row.GetString(5), row.GetString(6), started, ended, row.IsDBNull(9) ? null : row.GetString(9),
            row.GetInt64(10), row.GetInt64(11), row.GetString(12), row.IsDBNull(13) ? null : row.GetInt64(13),
            partial && gapStart <= gapEnd ? gapStart : null, partial && gapStart <= gapEnd ? gapEnd : null);
    }

    public Page<SessionAuditAccount> QuerySessionAuditAccounts(SessionAuditFilter filter, int page, int pageSize)
    {
        ValidateFilter(filter);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        var query = new AuditQuery(filter, ExpiredBefore(db, tx));
        string resources = filter.TargetIp == null ? "" : query.Resources();
        string where = query.Sessions(resources);
        long count = (long)One(db, tx, $"SELECT count(DISTINCT h.user_id) FROM tunnel_history h WHERE {where}", query.Arguments)!;
        // 名称取筛选范围中最近的会话快照；账号改名、删除后重建都不改变历史归属。
        string sql = $"""
            WITH matches AS (
                SELECT h.user_id,h.username,h.started_utc,
                    count(*) OVER (PARTITION BY h.user_id) AS sessions,
                    row_number() OVER (PARTITION BY h.user_id ORDER BY h.started_utc DESC,h.id DESC) AS position
                FROM tunnel_history h WHERE {where}
            )
            SELECT user_id,username,sessions,started_utc FROM matches WHERE position=1
            ORDER BY started_utc DESC,user_id
            """ + query.PageClause(page, pageSize);
        return new(Rows(db, tx, sql, r => new SessionAuditAccount(r.GetString(0), r.GetString(1),
            r.GetInt64(2), r.GetDateTimeOffset(3)), query.Arguments), count, page, pageSize);
    }

    public Page<SessionAuditEntry> QuerySessionAudits(SessionAuditFilter filter, int page, int pageSize)
    {
        ValidateFilter(filter);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        long cutoff = ExpiredBefore(db, tx);
        var query = new AuditQuery(filter, cutoff);
        string resources = query.Resources();
        string where = query.Sessions(resources);
        long count = (long)One(db, tx, $"SELECT count(*) FROM tunnel_history h WHERE {where}", query.Arguments)!;
        string sql = $"SELECT {SessionColumns(resources)} FROM tunnel_history h WHERE {where} ORDER BY h.started_utc DESC,h.id DESC" + query.PageClause(page, pageSize);
        var retainedFrom = DateTimeOffset.FromUnixTimeSeconds(cutoff);
        var now = DateTimeOffset.UtcNow;
        return new(Rows(db, tx, sql, r => ReadAuditEntry(r, retainedFrom, now), query.Arguments), count, page, pageSize);
    }

    public SessionAuditDetails QuerySessionResources(string sessionId, SessionAuditFilter filter, int page, int pageSize)
    {
        _ = Id(sessionId);
        ValidateFilter(filter);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        long cutoff = ExpiredBefore(db, tx);
        var query = new AuditQuery(filter, cutoff);
        string resources = query.Resources();
        string byId = query.SessionId(sessionId);
        var retainedFrom = DateTimeOffset.FromUnixTimeSeconds(cutoff);
        var now = DateTimeOffset.UtcNow;
        var session = Rows(db, tx, $"SELECT {SessionColumns(resources)} FROM tunnel_history h WHERE {byId}",
            r => ReadAuditEntry(r, retainedFrom, now), query.Arguments).SingleOrDefault();
        if (session == null || session.EndedAt < retainedFrom) throw StoreFault.Missing();
        string sql = $"""
            SELECT r.target_ip,min(r.first_ticks),max(r.last_ticks),sum(r.packets),sum(r.bytes)
            FROM session_resources r JOIN tunnel_history h ON h.id=r.session_id WHERE {byId} AND {resources}
            GROUP BY r.target_ip ORDER BY max(r.last_ticks) DESC,r.target_ip
            """ + query.PageClause(page, pageSize);
        var items = Rows(db, tx, sql, r => new SessionAuditResource(r.GetString(0), new(r.GetInt64(1), TimeSpan.Zero),
            new(r.GetInt64(2), TimeSpan.Zero), r.GetInt64(3), r.GetInt64(4)), query.Arguments);
        return new(session, new(items, session.TargetCount ?? 0, page, pageSize));
    }
}
