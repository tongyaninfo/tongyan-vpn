using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public void StartTunnel(TunnelSessionInfo session, int? policyRevision = null, int? userRevision = null, bool collectResources = false)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        long userId = Id(session.UserId);
        if (One(db, tx, "SELECT 1 FROM leases WHERE address=$p0 OR session_id=$p1", session.Address, session.Id) != null)
            throw StoreFault.Conflict("隧道地址或会话已被分配。");
        // 组名可重新使用，策略修订号也仅在组内唯一。写租约时再次核对认证选中的组。
        var access = Rows(db, tx, """
            SELECT g.id,u.allow_multi_login,g.address_pool,m.static_ipv4_offset
            FROM vpn_groups g JOIN memberships m ON g.id=m.group_id JOIN users u ON m.user_id=u.id
            WHERE g.name=$p0 AND g.enabled=1 AND u.id=$p1 AND u.enabled=1 AND ($p2 IS NULL OR g.revision=$p2) AND ($p3 IS NULL OR u.vpn_auth_revision=$p3)
                AND ($p4 IS NULL OR g.id=$p4)
            """, row => (GroupId: row.GetInt64(0), AllowMultiLogin: row.GetBoolean(1), Pool: row.GetString(2),
                Offset: row.IsDBNull(3) ? (int?)null : row.GetInt32(3)), session.GroupName, userId, policyRevision, userRevision,
            session.GroupId == null ? null : Id(session.GroupId));
        if (access.Count == 0) throw StoreFault.Conflict("组策略或成员状态已变更，请重新认证。");
        var (groupId, allowMultiLogin, pool, fixedOffset) = access.Single();
        // 在同一写事务中检查并占用。旧票据也执行当前策略，跨组并发 CONNECT 只有一条能提交首个租约。
        if (!allowMultiLogin && One(db, tx, """
            SELECT 1 FROM tunnel_history h JOIN leases l ON l.session_id=h.id
            WHERE h.user_id=$p0 AND h.ended_utc IS NULL LIMIT 1
            """, userId) != null)
            throw new StoreFault(409, "ACCOUNT_ALREADY_CONNECTED", "此账号已有 VPN 连接，请先断开再登录。");
        // CONNECT 的内存快照与管理面可能交错。在写租约的事务内核对候选归属，只有自己的固定地址已由同组会话使用时才发动态地址。
        int offset = StaticIpOffset(pool, session.Address);
        if (One(db, tx, "SELECT 1 FROM memberships WHERE group_id=$p0 AND static_ipv4_offset=$p1 AND user_id<>$p2", groupId, offset, userId) != null ||
            (fixedOffset.HasValue && fixedOffset != offset && One(db, tx, """
                SELECT 1 FROM leases l JOIN tunnel_history h ON h.id=l.session_id
                WHERE l.address=$p0 AND h.user_id=$p1 AND h.policy_group_id=$p2
                """, StaticIpAddress(pool, fixedOffset.Value), userId, groupId) == null))
            throw new StoreFault(409, "STATIC_IP_CHANGED", "静态 IP 分配状态已更新，请重新获取地址。");
        Run(db, tx, """
            INSERT INTO tunnel_history(id,user_id,username,group_name,address,remote_address,started_utc,rx,tx,policy_revision,policy_group_id,audit_state)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,0,0,$p7,$p8,$p9)
            """, session.Id, userId, session.Username, session.GroupName, session.Address, session.RemoteAddress,
            session.StartedAt.UtcDateTime.ToString("O"), policyRevision, groupId, collectResources ? "collecting" : "uncollected");
        Run(db, tx, "INSERT INTO leases VALUES($p0,$p1)", session.Address, session.Id);
        var fields = new Dictionary<string, string> { ["sessionId"] = session.Id, ["userId"] = session.UserId,
            ["groupId"] = groupId.ToString(), ["address"] = session.Address };
        if (policyRevision.HasValue) fields["policyRevision"] = policyRevision.Value.ToString();
        StageActivity(tx, new SyslogActivity("vpn-pool", "lease.allocated", 6, fields));
        CommitWithActivities(tx);
    }
    public void EndTunnel(TunnelSessionInfo session, string reason) => EndTunnel(session, reason, null);

    public void EndTunnel(TunnelSessionInfo session, string reason, bool? resourceAuditComplete)
    {
        using var db = Open(); using var tx = db.BeginTransaction();
        int leases = Run(db, tx, "DELETE FROM leases WHERE session_id=$p0", session.Id);
        int ended = Run(db, tx, "UPDATE tunnel_history SET rx=$p0,tx=$p1,ended_utc=$p2,reason=$p3 WHERE id=$p4 AND ended_utc IS NULL",
            session.BytesReceived, session.BytesSent, Now(), reason, session.Id);
        if (resourceAuditComplete.HasValue)
            Run(db, tx, "UPDATE tunnel_history SET audit_state=$p0 WHERE id=$p1 AND audit_state='collecting'",
                resourceAuditComplete.Value ? "complete" : "partial", session.Id);
        var fields = new Dictionary<string, string> { ["sessionId"] = session.Id, ["userId"] = session.UserId, ["address"] = session.Address };
        if (leases > 0)
            StageActivity(tx, new SyslogActivity("vpn-pool", "lease.released", 6, new Dictionary<string, string>(fields)));
        if (ended > 0)
        {
            // 管理员填写的强退理由只保留在本地；外发统一使用受控原因码。
            var classification = reason switch
            {
                "client-disconnected" or "idle-timeout" or "session-timeout" => (reason, 6),
                "server-shutdown" or "account-access-revoked" => (reason, 5),
                "authorization-store-unavailable" or "tun-write-failed" => (reason, 3),
                "connection-closed" or "connect-response-incomplete" or "invalid-cstp-frame" or "backpressure" or "dpd-timeout" => (reason, 4),
                _ when reason.StartsWith("admin: ", StringComparison.Ordinal) => ("admin-disconnect", 5),
                _ => ("unknown", 4)
            };
            fields["reasonCode"] = classification.Item1;
            fields["rxBytes"] = session.BytesReceived.ToString();
            fields["txBytes"] = session.BytesSent.ToString();
            fields["durationSeconds"] = Math.Max(0, (long)(DateTimeOffset.UtcNow - session.StartedAt).TotalSeconds).ToString();
            StageActivity(tx, new SyslogActivity("vpn-session", "session.disconnected", classification.Item2, fields));
        }
        CommitWithActivities(tx);
    }
    public void RecoverTunnels()
    {
        using var db = Open(); using var tx = db.BeginTransaction();
        // 即使会话结束已写入，进程中断时仍可能有尚未持久化的末批数据。
        Run(db, tx, "UPDATE tunnel_history SET audit_state='partial' WHERE audit_state='collecting'");
        int sessions = Run(db, tx, "UPDATE tunnel_history SET ended_utc=$p0,reason='daemon_restarted' WHERE ended_utc IS NULL", Now());
        int leases = Run(db, tx, "DELETE FROM leases");
        if (sessions > 0 || leases > 0)
            StageActivity(tx, new SyslogActivity("vpn-pool", "lease.recovered", 4,
                new Dictionary<string, string> { ["sessions"] = sessions.ToString(), ["leases"] = leases.ToString() }));
        CommitWithActivities(tx);
    }
    public Page<HistoryEntry> ListHistory(int page = 1, int pageSize = 50) => List("tunnel_history",
        "id,user_id,username,group_name,address,remote_address,started_utc,rx,tx,ended_utc,reason", "started_utc DESC,id DESC",
        r => new HistoryEntry(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
            r.GetDateTimeOffset(6), r.GetInt64(7), r.GetInt64(8), r.IsDBNull(9) ? null : r.GetDateTimeOffset(9), r.IsDBNull(10) ? null : r.GetString(10)), page, pageSize);
}
