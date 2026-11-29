using System.Globalization;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public sealed record RetentionCounts(int History, int Audit, int Logins, int Failures, int Traffic, bool More)
    {
        public int Resources { get; init; }
        public int SecurityEvents { get; init; }
        public int ReleasedSecurityBans { get; init; }
        public int ArchivedSecurityEvidence { get; init; }
    }

    // 每张表最多处理一批，尽快让出 SQLite 唯一写锁。未结束的会话不参与清理。
    public bool PruneExpired(DateTimeOffset now, int historyDays, int auditDays) =>
        PruneExpiredWithCounts(now, historyDays, auditDays).More;

    public RetentionCounts PruneExpiredWithCounts(DateTimeOffset now, int historyDays, int auditDays, int trafficDays = 90)
    {
        if (historyDays is < 1 or > 3650 || auditDays is < 1 or > 3650)
            throw new ArgumentOutOfRangeException(nameof(historyDays));
        if (trafficDays is < 1 or > 3650) throw new ArgumentOutOfRangeException(nameof(trafficDays));
        const int batchSize = 512;
        var utc = now.ToUniversalTime();
        string Cutoff(int days) => utc.AddDays(-days).ToString("O", CultureInfo.InvariantCulture);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        historyDays = ReadSessionRetention(db, tx, historyDays).Days;
        var historyCutoff = utc.AddDays(-historyDays);
        AdvanceSessionCutoff(db, tx, historyCutoff);
        long expiredBefore = ExpiredBefore(db, tx);
        var recordedCutoff = DateTimeOffset.FromUnixTimeSeconds(expiredBefore);
        if (recordedCutoff > historyCutoff) historyCutoff = recordedCutoff;
        int resources = Run(db, tx, """
            DELETE FROM session_resources WHERE (session_id,minute_utc,target_ip) IN
            (SELECT session_id,minute_utc,target_ip FROM session_resources WHERE minute_utc < $p0 ORDER BY minute_utc LIMIT $p1)
            """, expiredBefore, batchSize);
        int history = Run(db, tx, """
            DELETE FROM tunnel_history WHERE id IN
            (SELECT id FROM tunnel_history h WHERE ended_utc < $p0 AND NOT EXISTS
                (SELECT 1 FROM session_resources r WHERE r.session_id=h.id) ORDER BY ended_utc LIMIT $p1)
            """, historyCutoff.ToString("O", CultureInfo.InvariantCulture), batchSize);
        int audit = Run(db, tx, """
            DELETE FROM audit WHERE id IN
            (SELECT id FROM audit WHERE occurred_utc < $p0 ORDER BY occurred_utc LIMIT $p1)
            """, Cutoff(auditDays), batchSize);
        int logins = Run(db, tx, """
            DELETE FROM admin_sessions WHERE rowid IN
            (SELECT rowid FROM admin_sessions WHERE expires_utc <= $p0 LIMIT $p1)
            """, Cutoff(0), batchSize);
        int failures = PruneAuthFailures(db, tx, Cutoff(0), batchSize);
        int traffic = Run(db, tx, """
            DELETE FROM traffic_10s WHERE (user_id,bucket_utc,batch_id) IN
            (SELECT user_id,bucket_utc,batch_id FROM traffic_10s WHERE bucket_utc <= $p0 ORDER BY bucket_utc LIMIT $p1)
            """, utc.AddDays(-trafficDays).ToUnixTimeSeconds() - 10, batchSize);
        var security = PruneSecurity(db, tx, utc, batchSize);
        CommitWithActivities(tx);
        return new(history, audit, logins, failures, traffic,
            history == batchSize || audit == batchSize || logins == batchSize || failures == batchSize || traffic == batchSize ||
            resources == batchSize || security.Events == batchSize || security.ReleasedBans == batchSize ||
            security.ArchivedEvidence == batchSize)
        {
            Resources = resources,
            SecurityEvents = security.Events,
            ReleasedSecurityBans = security.ReleasedBans,
            ArchivedSecurityEvidence = security.ArchivedEvidence
        };
    }
}
