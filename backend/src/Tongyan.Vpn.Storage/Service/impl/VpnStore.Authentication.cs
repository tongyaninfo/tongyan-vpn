using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private sealed record Account(long Id, string Name, string Role, bool Enabled, string Hash, int AuthRevision);
    // 未注册名称也走相同 KDF；限制同时进行的慢哈希，避免连接堆积耗尽线程。
    private static readonly Lazy<string> DummyHash = new(() => CredentialHash.Encode(Convert.ToHexString(RandomNumberGenerator.GetBytes(32))));
    private static readonly SemaphoreSlim HashSlots = new(4);
    private static Account? AccountByName(SqliteConnection db, SqliteTransaction? tx, string username) =>
        Rows(db, tx, "SELECT id,username,role,enabled,password_hash,vpn_auth_revision FROM users WHERE username=$p0",
            r => new Account(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetBoolean(3), r.GetString(4), r.GetInt32(5)), username).SingleOrDefault();

    private T? Login<T>(string username, string password, string source, bool admin,
        Func<SqliteConnection, SqliteTransaction, Account, T?> authorize, string? requestedGroup = null) where T : class
    {
        if (InvalidCredentialInput(username,password)) return null;
        var name = username.Trim();
        var sourceIp = IPAddress.TryParse(source, out var parsedIp) ? SecurityIpAddress.Normalize(parsedIp) : null;
        var accountKey = "name:" + CredentialHash.Digest(name.ToUpperInvariant());
        var sourceKey = SourceFailureKey(sourceIp ?? source);
        var formerSourceKey = FormerSourceFailureKey(parsedIp, source, sourceIp);
        if (!HashSlots.Wait(0)) throw new StoreFault(429, "AUTH_LIMIT", "登录请求过多，请稍后重试。");
        try
        {
            using var db = Open();
            CheckLocks(db, null, Now(), accountKey, sourceKey, formerSourceKey);
            var candidate = AccountByName(db, null, name);
            bool valid = CredentialHash.Verify(password, candidate?.Hash ?? DummyHash.Value);
            using var tx = db.BeginTransaction(deferred: false);
            var instant = DateTimeOffset.UtcNow;
            string now = instant.ToString("O", CultureInfo.InvariantCulture);
            CheckLocks(db, tx, now, accountKey, sourceKey, formerSourceKey);
            const string expiredFilter = "key IN ($p0,$p1,$p2) AND expires_utc<=$p3";
            var expired = Rows(db, tx, $"SELECT key,locked FROM auth_failures WHERE {expiredFilter}",
                ReadExpiryState, accountKey, sourceKey, formerSourceKey, now);
            AuditExpiredLocks(db, tx, expired);
            if (expired.Count > 0) Run(db, tx, $"DELETE FROM auth_failures WHERE {expiredFilter}", accountKey, sourceKey, formerSourceKey, now);
            var current = candidate is null ? null : AccountByName(db, tx, name);
            T? result = null;
            if (valid && current is { Enabled: true } && candidate!.Id == current.Id &&
                candidate.AuthRevision == current.AuthRevision && (!admin || current.Role == "Admin"))
                result = authorize(db, tx, current);
            var entry = admin ? "admin" : "vpn";
            var context = new EmailEventContext(entry, current?.Name, sourceIp, null, null, [],
                LoginGroupName: (result as VpnIdentity)?.Group.Name);
            if (result is null)
            {
                // 分别统计账号与来源，不能用某个账号的成功登录重置来源失败计数。
                var rule = ReadSecurityLoginRule(db, tx);
                string end = instant.AddMinutes(15).ToString("O", CultureInfo.InvariantCulture);
                var accountLockedUntil = IncrementAuthFailure(db, tx, accountKey, rule.AccountThreshold, end, context);
                var sourceLockedUntil = IncrementAuthFailure(db, tx, sourceKey, rule.SourceThreshold, end, context);
                // 通用审计、Syslog 和邮件只接收已识别账号；提交的账号文本只在管理员专用明细保留。
                var denied = Audit(db, tx, current?.Name ?? "unknown", admin ? "admin.login.denied" : "vpn.login.denied", "login", AuthSource(sourceIp ?? source));
                RecordSecurityLoginFailure(db, tx, denied, username, sourceIp, valid ? "access_denied" : "invalid_credentials",
                    accountLockedUntil, sourceLockedUntil);
                QueueAuthEmail(db, tx, denied, "loginFailure", context, requestedGroup: requestedGroup);
            }
            else
            {
                Run(db, tx, "DELETE FROM auth_failures WHERE key=$p0", accountKey);
                // 只记录通过组授权的 VPN 登录；不改配置修订号，已有会话仍然有效。
                if (!admin)
                {
                    Run(db, tx, "UPDATE users SET last_vpn_login_ip=$p0,last_vpn_login_utc=$p1 WHERE id=$p2", sourceIp, now, current!.Id);
                }
                var accepted = Audit(db, tx, current!.Name, admin ? "admin.login" : "vpn.login", "login", AuthSource(sourceIp ?? source));
                QueueAuthEmail(db, tx, accepted, "loginSuccess", context);
            }
            CommitWithActivities(tx);
            return result;
        }
        finally { HashSlots.Release(); }
    }
    private static string SourceFailureKey(string source) => "source:" + CredentialHash.Digest(source);

    private static string? FormerSourceFailureKey(IPAddress? ip, string source, string? normalized)
    {
        if (ip is null) return null;
        // 旧管理端曾把 IPv4 映射地址作为另一条来源键；有效的旧锁也须生效至原到期点。
        if (ip.AddressFamily == AddressFamily.InterNetwork || ip.IsIPv4MappedToIPv6)
            return SourceFailureKey(ip.MapToIPv6().ToString());
        return source == normalized ? null : SourceFailureKey(source);
    }

    private string? IncrementAuthFailure(SqliteConnection db, SqliteTransaction tx, string key, int threshold,
        string windowEnd, EmailEventContext context)
    {
        var counter = Rows(db, tx, """
            INSERT INTO auth_failures(key,attempts,expires_utc) VALUES($p0,1,$p1)
            ON CONFLICT(key) DO UPDATE SET attempts=attempts+1 RETURNING attempts,expires_utc
            """, row => (Attempts: row.GetInt64(0), WindowEnd: row.GetString(1)), key, windowEnd).Single();
        // 下调阈值只在下一次失败时判定；锁定仍沿用首个失败建立的截止时间。
        if (counter.Attempts < threshold) return null;

        Run(db, tx, "UPDATE auth_failures SET locked=1 WHERE key=$p0", key);
        var fields = LockScope(key);
        var locked = context with { Scope = fields["scope"], ExpiresUtc = DateTimeOffset.Parse(counter.WindowEnd, CultureInfo.InvariantCulture) };
        if (locked.Scope == "source") locked = locked with { Username = null };
        Run(db, tx, "INSERT INTO email_lock_context(key,context) VALUES($p0,$p1)", key, JsonSerializer.Serialize(locked));
        var lockId = Audit(db, tx, "system", "auth.lock", key, fields);
        QueueAuthEmail(db, tx, lockId, "lock", locked);
        return counter.WindowEnd;
    }

    private static (string Key, bool Locked) ReadExpiryState(SqliteDataReader row) => (row.GetString(0), row.GetBoolean(1));

    // 两个宿主按同一边界聚合畸形输入事件，不让未进入慢哈希/锁定保护的请求逐条写库。
    public static bool InvalidCredentialInput(string? username, string? password) =>
        username is not { Length: > 0 and <= 64 } || password is not { Length: > 0 and <= 128 };
    private static Dictionary<string, string> LockScope(string key) =>
        new() { ["scope"] = key.StartsWith("name:",StringComparison.Ordinal) ? "account" : "source" };

    private void AuditExpiredLocks(SqliteConnection db, SqliteTransaction tx, List<(string Key, bool Locked)> expired)
    {
        foreach (var item in expired)
        {
            if (!item.Locked) continue;
            var auditId = Audit(db, tx, "system", "auth.unlock.expired", item.Key, LockScope(item.Key));
            // 升级前建立的锁只有摘要，根据实际过期时间发出通知；不猜测账号或来源。
            var locked = Rows(db, tx, """
                SELECT f.expires_utc,c.context FROM auth_failures f LEFT JOIN email_lock_context c ON c.key=f.key WHERE f.key=$p0
                """, r => (Expires: r.GetDateTimeOffset(0), Context: r.IsDBNull(1) ? null : r.GetString(1)), item.Key).Single();
            var context = locked.Context == null ? new EmailEventContext("system",null,null,LockScope(item.Key)["scope"],locked.Expires,[]) :
                JsonSerializer.Deserialize<EmailEventContext>(locked.Context)!;
            QueueAuthEmail(db, tx, auditId, "unlock", context, locked.Expires);
        }
    }
    private int PruneAuthFailures(SqliteConnection db, SqliteTransaction tx, string cutoff, int batchSize)
    {
        var expired = Rows(db, tx, "SELECT key,locked FROM auth_failures WHERE expires_utc<=$p0 ORDER BY expires_utc,key LIMIT $p1",
            ReadExpiryState, cutoff, batchSize);
        AuditExpiredLocks(db, tx, expired);
        return Run(db, tx, "DELETE FROM auth_failures WHERE key IN (SELECT key FROM auth_failures WHERE expires_utc<=$p0 ORDER BY expires_utc,key LIMIT $p1)", cutoff, batchSize);
    }
    private static void CheckLocks(SqliteConnection db, SqliteTransaction? tx, string now,
        string accountKey, string sourceKey, string? formerSourceKey)
    {
        if (One(db, tx, "SELECT 1 FROM auth_failures WHERE expires_utc>$p0 AND locked=1 AND key IN ($p1,$p2,$p3) LIMIT 1",
            now, accountKey, sourceKey, formerSourceKey) != null) throw new StoreFault(429, "AUTH_LIMIT", "登录请求过多，请稍后重试。");
    }

    public sealed record LoginSession(string Cookie, AdminIdentity Identity);
    private static string Csrf(string cookie) => CredentialHash.Digest("csrf:" + cookie);
    public LoginSession? LoginAdmin(string username, string password, string source) =>
        Login(username, password, source, true, (db, tx, account) =>
        {
            string cookie = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            Run(db, tx, "DELETE FROM admin_sessions WHERE expires_utc <= $p0", Now());
            Run(db, tx, "INSERT INTO admin_sessions VALUES($p0,$p1,$p2)", CredentialHash.Digest(cookie),
                account.Id, DateTimeOffset.UtcNow.AddHours(8).ToString("O"));
            return new LoginSession(cookie, new(account.Id.ToString(), account.Name, account.Role, Csrf(cookie)));
        });

    // 在业务写事务内再次核对角色和管理会话，锁定从 HTTP 鉴权到提交之间的并发撤权窗口。
    private void RequireAdmin(SqliteConnection db, SqliteTransaction tx, string actor, string? cookie, params string[] permittedMcpTools)
    {
        if (mcpOperation.Value is { } op)
        {
            if (actor != op.Actor || cookie != op.Credential || !permittedMcpTools.Contains(op.Tool,StringComparer.Ordinal))
                throw McpDenied();
            ValidateMcpGrant(db,tx,op);
            return;
        }
        var match = One(db, tx, """
            SELECT 1 FROM users u WHERE u.username=$p0 AND u.enabled=1 AND u.role='Admin' AND
            ($p1 IS NULL OR EXISTS(SELECT 1 FROM admin_sessions s WHERE s.user_id=u.id AND s.token_hash=$p1 AND s.expires_utc>$p2))
            """, actor, cookie == null ? null : CredentialHash.Digest(cookie), Now());
        if (match == null) throw new StoreFault(403, "AUTH_REVOKED", "管理员权限或会话已失效。");
    }
    private const string ActiveAdminSession = """
        SELECT u.id,u.username,u.role FROM users u JOIN admin_sessions s ON u.id=s.user_id WHERE s.token_hash=$p0
        AND s.expires_utc>$p1 AND u.enabled=1 AND u.role='Admin'
        """;

    public AdminIdentity? ReadAdmin(string? cookie)
    {
        if (cookie is not { Length: 64 }) return null;
        using var db = Open();
        return Rows(db, null, ActiveAdminSession, r => new AdminIdentity(Key(r, 0), r.GetString(1), r.GetString(2), Csrf(cookie)),
            CredentialHash.Digest(cookie), Now()).SingleOrDefault();
    }

    public void Logout(string cookie, string actor)
    {
        using var db = Open(); using var tx = db.BeginTransaction();
        Run(db, tx, "DELETE FROM admin_sessions WHERE token_hash=$p0", CredentialHash.Digest(cookie));
        Audit(db, tx, actor, "admin.logout", "login");
        CommitWithActivities(tx);
    }
    public string[] GetVpnGroups()
    {
        using var db = Open();
        return Rows(db, null, "SELECT name FROM vpn_groups WHERE enabled=1 ORDER BY name LIMIT 256", r => r.GetString(0)).ToArray();
    }
    private static VpnIdentity? ResolveAccess(SqliteConnection db, SqliteTransaction tx, long userId, string name, string? groupName,
        int userRevision, bool forTunnel = false)
    {
        var groups = Rows(db, tx, $"""
            SELECT {GroupColumns},u.allow_intra_group_access AS user_intra,u.allow_cross_group_access AS user_cross,
                u.allow_multi_login
            FROM vpn_groups g JOIN memberships m ON m.group_id=g.id JOIN users u ON u.id=m.user_id
            WHERE m.user_id=$p0 AND g.enabled=1 AND ($p1 IS NULL OR g.name=$p1) ORDER BY g.id LIMIT 2
            """, row => new VpnIdentity(userId.ToString(), name, ReadGroup(row), userRevision)
            {
                AllowMultiLogin = row.GetBoolean(row.GetOrdinal("allow_multi_login")),
                AllowIntraGroupAccess = row.GetBoolean(row.GetOrdinal("user_intra")),
                AllowCrossGroupAccess = row.GetBoolean(row.GetOrdinal("user_cross"))
            }, userId, string.IsNullOrWhiteSpace(groupName) ? null : groupName);
        if (groups.Count != 1) return null;
        var identity = groups[0];
        if (!forTunnel) return identity;
        long groupId = Id(identity.Group.Id);
        var (network, _) = PoolRange(identity.Group.AddressPool);
        var reserved = new HashSet<uint>();
        uint? preferred = null;
        using (var command = Cmd(db, tx, """
            SELECT user_id,static_ipv4_offset FROM memberships WHERE group_id=$p0 AND static_ipv4_offset IS NOT NULL
            """, groupId))
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                uint address = checked(network + (uint)reader.GetInt32(1));
                reserved.Add(address);
                if (reader.GetInt64(0) == userId) preferred = address;
            }
        }
        // 只在 CONNECT 复核时读取。在同一事务取得组策略及其余启用组的池，避免长时间持票或逐包查库。
        return identity with
        {
            StaticIpv4Address = preferred,
            ReservedIpv4Addresses = reserved,
            OtherGroupAddressPools = Rows(db, tx,
                "SELECT address_pool FROM vpn_groups WHERE enabled=1 AND id<>$p0 ORDER BY id",
                row => row.GetString(0), groupId).ToArray()
        };
    }
    public VpnIdentity? AuthenticateVpn(string username, string password, string? groupName, string source = "local") =>
        Login(username, password, source, false,
            (db, tx, account) => ResolveAccess(db, tx, account.Id, account.Name, groupName, account.AuthRevision), groupName);
    public VpnIdentity? ValidateVpnAccess(string userId, string groupName)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: true);
        var id = Id(userId);
        var accounts = Rows(db, tx, "SELECT username,vpn_auth_revision FROM users WHERE id=$p0 AND enabled=1", r => (Name: r.GetString(0), Revision: r.GetInt32(1)), id);
        return accounts.Count == 0 ? null : ResolveAccess(db, tx, id, accounts[0].Name, groupName, accounts[0].Revision, forTunnel: true);
    }
    public Dictionary<(string UserId, string GroupId), int> GetActiveAccess(IReadOnlyList<(string UserId, string GroupId)> requests) =>
        GetActivePeerAccess(requests).ToDictionary(pair => pair.Key, pair => pair.Value.UserRevision);

    public Dictionary<(string UserId, string GroupId), VpnPeerAccess> GetActivePeerAccess(IReadOnlyList<(string UserId, string GroupId)> requests)
    {
        if (requests.Count > 128) throw new ArgumentOutOfRangeException(nameof(requests));
        if (requests.Count == 0) return [];
        // 动态部分只包含服务端从索引生成的参数占位符；标识符在查询外验证并单独绑定。
        var slots = new List<string>();
        var arguments = new List<object>();
        foreach (var item in requests.Distinct())
        {
            int offset = arguments.Count;
            slots.Add($"($p{offset},$p{offset + 1})");
            arguments.Add(Id(item.UserId)); arguments.Add(Id(item.GroupId));
        }
        using var db = Open();
        string sql = $"""
            WITH requested(user_id,group_id) AS (VALUES {string.Join(",", slots)})
            SELECT u.id,g.id,u.vpn_auth_revision,g.allow_intra_group_access,u.allow_intra_group_access,u.allow_cross_group_access FROM requested r
            JOIN users u ON u.id=r.user_id AND u.enabled=1 JOIN vpn_groups g ON g.id=r.group_id AND g.enabled=1
            JOIN memberships m ON m.group_id=g.id AND m.user_id=u.id
            """;
        return Rows(db, null, sql, r => (Key: (Key(r, 0), Key(r, 1)),
                Access: new VpnPeerAccess(r.GetInt32(2), r.GetBoolean(3), r.GetBoolean(4), r.GetBoolean(5))), arguments.ToArray())
            .ToDictionary(row => row.Key, row => row.Access);
    }
    public static bool ValidateCsrf(string? provided, AdminIdentity user) =>
        provided is { Length: 64 } && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(provided), Encoding.ASCII.GetBytes(user.CsrfToken));
}
