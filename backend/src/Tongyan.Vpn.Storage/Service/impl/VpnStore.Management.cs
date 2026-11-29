using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private const string GroupColumns = "g.id,g.name,g.address_pool,g.dns,g.routes,g.excluded_routes,g.allowed_networks,g.timeout_minutes,g.full_tunnel,g.mtu,g.enabled,g.revision,g.welcome_banner,g.allow_intra_group_access";
    private const string UserColumns = """
        u.id,u.username,u.role,u.enabled,(SELECT json_group_array(CAST(m.group_id AS TEXT)) FROM memberships m WHERE m.user_id=u.id),
        u.revision,u.last_vpn_login_ip,u.last_vpn_login_utc,u.allow_multi_login,u.email,u.allow_intra_group_access,u.allow_cross_group_access
        """;
    private static string[] Strings(SqliteDataReader r, int i) => JsonSerializer.Deserialize<string[]>(r.GetString(i))!;
    private static GroupInfo ReadGroup(SqliteDataReader r)
    {
        bool fullTunnel = r.GetBoolean(8);
        var allowed = Strings(r, 6);
        // 旧全量组保留原 ACL；管理员下次以全量模式保存时才扩大到全部 IPv4。
        var networks = fullTunnel ? allowed : EffectiveSplitNetworks(Strings(r, 4), allowed);
        return new(Key(r, 0), r.GetString(1), r.GetString(2), Strings(r, 3), Strings(r, 5), networks,
            r.GetInt32(7), fullTunnel, r.GetInt32(9), r.GetBoolean(10), r.GetInt32(11))
            { WelcomeBanner = r.GetString(12), AllowIntraGroupAccess = r.GetBoolean(13) };
    }
    private static UserInfo ReadUser(SqliteDataReader r) => new(Key(r, 0), r.GetString(1), r.GetString(2), r.GetBoolean(3), Strings(r, 4),
        r.GetInt32(5), r.IsDBNull(6) ? null : r.GetString(6), r.IsDBNull(7) ? null : r.GetDateTimeOffset(7), r.GetBoolean(8),
        r.IsDBNull(9) ? null : r.GetString(9)) { AllowIntraGroupAccess = r.GetBoolean(10), AllowCrossGroupAccess = r.GetBoolean(11) };

    private Page<T> List<T>(string table, string columns, string order, Func<SqliteDataReader, T> map, int page, int pageSize)
    {
        var slice = Slice(page, pageSize);
        using var db = Open(); using var tx = db.BeginTransaction(deferred: true);
        // 表、列与排序均为内部固定值，分页参数做范围校验并绑定。
        long count = (long)One(db, tx, $"SELECT COUNT(*) FROM {table}")!;
        var items = Rows(db, tx, $"SELECT {columns} FROM {table} ORDER BY {order} LIMIT $p0 OFFSET $p1", map, slice.Limit, slice.Offset);
        return new(items, count, page, pageSize);
    }
    public Page<GroupInfo> ListGroups(int page = 1, int pageSize = 50) => List("vpn_groups g", GroupColumns, "g.name", ReadGroup, page, pageSize);

    public IReadOnlyList<GroupInfo> ReadManagedNetworkGroups()
    {
        // 一条 SELECT 读取同一 SQLite 快照，避免分页期间保存或恢复配置导致遗漏、重复组。
        // 比现有 256 组业务上限多读一条，让数据面能拒绝被截断的宿主配置。
        var settings = new SqliteConnectionStringBuilder(connectionString) { Mode = SqliteOpenMode.ReadOnly };
        using var db = new SqliteConnection(settings.ToString());
        db.Open();
        return Rows(db, null, $"SELECT {GroupColumns} FROM vpn_groups g WHERE g.enabled=1 ORDER BY g.id LIMIT 257", ReadGroup);
    }
    public Page<UserInfo> ListUsers(int page = 1, int pageSize = 50, string? search = null)
    {
        if (search is { Length: > 254 } || search?.Any(char.IsControl) == true)
            throw StoreFault.Invalid("搜索条件无效。");
        var keyword = search?.Trim();
        if (string.IsNullOrEmpty(keyword)) return List("users u", UserColumns, "u.username", ReadUser, page, pageSize);

        var (limit, offset) = Slice(page, pageSize);
        using var db = Open(); using var tx = db.BeginTransaction(deferred: true);
        // 先按字面内容匹配再分页；下划线、百分号等字符不作为 SQL 通配符。
        const string filter = "instr(lower(u.username),lower($p0))>0 OR instr(lower(u.email),lower($p0))>0";
        long total = (long)One(db, tx, $"SELECT COUNT(*) FROM users u WHERE {filter}", keyword)!;
        var users = Rows(db, tx, $"SELECT {UserColumns} FROM users u WHERE {filter} ORDER BY u.username LIMIT $p1 OFFSET $p2",
            ReadUser, keyword, limit, offset);
        return new(users, total, page, pageSize);
    }
    public Page<AuditEntry> ListAudit(int page = 1, int pageSize = 50) =>
        List("audit", "id,occurred_utc,actor,action,target", "id DESC", r => new AuditEntry(Key(r, 0), r.GetDateTimeOffset(1), r.GetString(2), r.GetString(3), r.GetString(4)), page, pageSize);
    private static (uint Start, uint End) PoolRange(string cidr)
    {
        string[] parts = cidr.Split('/');
        uint start = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(parts[0]).GetAddressBytes());
        return (start, start | (uint.MaxValue >> int.Parse(parts[1])));
    }
    private static void CheckList(string[]? items, Func<string, bool> allowed, int limit)
    {
        if (items is null || items.Length > limit || items.Any(x => !allowed(x)) || items.Distinct().Count() != items.Length)
            throw StoreFault.Invalid("网络列表格式无效、过长或包含重复项。");
    }

    private static string? NormalizeWelcomeBanner(string? banner)
    {
        if (banner is null) return null;
        // 字幕将作为 XML 文本返回，保存前统一各平台的换行并拒绝无法下发的字符。
        var text = banner.Replace("\r\n", "\n").Replace('\r', '\n');
        try { XmlConvert.VerifyXmlChars(text); }
        catch (XmlException) { throw StoreFault.Invalid("欢迎字幕含有无法在客户端显示的字符。"); }
        if (string.IsNullOrWhiteSpace(text)) return "";
        if (text.EnumerateRunes().Count() > 496) throw StoreFault.Invalid("欢迎字幕最多为 496 个字符。");
        return text;
    }
    // 旧拆分策略只保留同时被路由与授权覆盖的地址。两个 CIDR 相交时，交集必是其中较小的网段。
    private static string[] EffectiveSplitNetworks(string[]? legacyRoutes, string[] allowed)
    {
        if (legacyRoutes is null || legacyRoutes.SequenceEqual(allowed)) return allowed;
        var routes = legacyRoutes.Select(IPNetwork.Parse).ToArray();
        var permissions = allowed.Select(IPNetwork.Parse).ToArray();
        static bool Covers(IPNetwork outer, IPNetwork inner) =>
            outer.PrefixLength <= inner.PrefixLength && outer.Contains(inner.BaseAddress);
        return allowed.Where((_, i) => routes.Any(route => Covers(route, permissions[i])))
            .Concat(legacyRoutes.Where((_, i) => permissions.Any(net => Covers(net, routes[i]))))
            .Distinct(StringComparer.Ordinal).ToArray();
    }
    public GroupInfo SaveGroup(string? groupId, GroupRequest input, string actor, string? sessionCookie = null)
    {
        string name = input.Name?.Trim() ?? "";
        // 地址池允许管理员使用常见的 .0 简写。显式 CIDR 保留原掩码，持久化时总是规范 CIDR。
        if (input.AddressPool?.EndsWith(".0",StringComparison.Ordinal) == true && GroupNetworkInput.IsAddress(input.AddressPool))
            input = input with { AddressPool = input.AddressPool + "/24" };
        if (name.Length is < 1 or > 64 || name.Any(char.IsControl) || input.AddressPool is null ||
            !GroupNetworkInput.TryNetwork(input.AddressPool, out var addressPool) ||
            addressPool.PrefixLength is < 16 or > 30 ||
            input.Mtu is < 576 or > 1500 || input.SessionTimeoutMinutes is < 1 or > 1440)
            throw StoreFault.Invalid("组名称、IPv4 地址池、MTU 或超时无效。");
        CheckList(input.Dns, GroupNetworkInput.IsAddress, 8);
        var welcomeBanner = NormalizeWelcomeBanner(input.WelcomeBanner);
        var excluded = GroupNetworkInput.Normalize(input.ExcludedRoutes, GroupNetworkInput.ExcludedLimit);
        // 全量模式的授权由服务端固定；旧管理台随请求附带的拆分清单不参与计算。
        string[] networks;
        if (input.FullTunnel)
            networks = ["0.0.0.0/0"];
        else
        {
            var routes = input.Routes is null ? null : GroupNetworkInput.Normalize(input.Routes, GroupNetworkInput.AllowedLimit);
            var allowed = GroupNetworkInput.Normalize(input.AllowedNetworks, GroupNetworkInput.AllowedLimit);
            networks = EffectiveSplitNetworks(routes, allowed);
            if (networks.Length > GroupNetworkInput.AllowedLimit) throw GroupNetworkInput.TooMany(GroupNetworkInput.AllowedLimit);
        }
        var id = groupId is null ? ids.NewId() : Id(groupId);
        using var db = Open(); using var tx = db.BeginTransaction();
        RequireAdmin(db, tx, actor, sessionCookie, groupId == null ? "vpn_group_create" : "vpn_group_policy");
        if (mcpOperation.Value != null && groupId != null && One(db,tx,"SELECT enabled FROM vpn_groups WHERE id=$p0",id) is long enabled && (enabled != 0) != input.Enabled) throw McpDenied();
        if (One(db, tx, "SELECT 1 FROM vpn_groups WHERE name=$p0 AND id<>$p1", name, id) != null)
            throw StoreFault.Conflict("组名称已存在。");
        var pool = PoolRange(input.AddressPool);
        foreach (var existing in Rows(db, tx, "SELECT address_pool FROM vpn_groups WHERE id<>$p0", r => PoolRange(r.GetString(0)), id))
            if (pool.Start <= existing.End && existing.Start <= pool.End) throw StoreFault.Conflict("地址池与其他组重叠。");
        if (groupId != null && One(db, tx, "SELECT address_pool FROM vpn_groups WHERE id=$p0", id) is string oldPool && oldPool != input.AddressPool)
            RebaseStaticIps(db, tx, id, input.AddressPool);
        if (groupId == null && (long)One(db, tx, "SELECT count(*) FROM vpn_groups")! >= 256)
            throw StoreFault.Conflict("已达到 256 个组的上限。");
        // 在同一事务内镜像到原有列，使旧版进程也按同一份配置下发和过滤。
        string networksJson = JsonSerializer.Serialize(networks);
        object?[] args = [id,name,input.AddressPool,JsonSerializer.Serialize(input.Dns),networksJson,
            JsonSerializer.Serialize(excluded),networksJson,input.SessionTimeoutMinutes,
            input.FullTunnel,input.Mtu,input.Enabled,welcomeBanner,input.AllowIntraGroupAccess,input.Revision];
        // 兼容原表要求的非空列 max_sessions；已有组继续保留历史列值，接入策略不读取这些列。
        if (groupId == null)
            Run(db, tx, """
                INSERT INTO vpn_groups(id,name,address_pool,dns,routes,excluded_routes,allowed_networks,timeout_minutes,
                    full_tunnel,mtu,max_sessions,enabled,welcome_banner,allow_intra_group_access,revision)
                VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9,1,$p10,COALESCE($p11,''),COALESCE($p12,1),1)
                """, args[..13]);
        else
            CheckRevision(Run(db, tx, """
                UPDATE vpn_groups SET name=$p1,address_pool=$p2,dns=$p3,routes=$p4,excluded_routes=$p5,allowed_networks=$p6,
                timeout_minutes=$p7,full_tunnel=$p8,mtu=$p9,enabled=$p10,
                welcome_banner=COALESCE($p11,welcome_banner),allow_intra_group_access=COALESCE($p12,allow_intra_group_access),
                revision=revision+1 WHERE id=$p0 AND revision=$p13
                """, args));
        var result = Rows(db, tx, $"SELECT {GroupColumns} FROM vpn_groups g WHERE g.id=$p0", ReadGroup, id).Single();
        var fields = TargetFields(result.Id);
        fields["policyRevision"] = result.Revision.ToString();
        fields["allowIntraGroupAccess"] = result.AllowIntraGroupAccess ? "true" : "false";
        string target = input.AllowIntraGroupAccess.HasValue
            ? $"{result.Id} allowIntraGroupAccess={fields["allowIntraGroupAccess"]}" : result.Id;
        Audit(db, tx, actor, groupId == null ? "group.create" : "group.update", target, fields);
        Run(db, tx, "INSERT INTO policy_versions VALUES($p0,$p1,$p2,$p3)", id, result.Revision, JsonSerializer.Serialize(result), Now());
        CommitWithActivities(tx);
        return result;
    }
    public void DeleteGroup(string groupId, int revision, string actor, string? sessionCookie = null)
    {
        var id = Id(groupId);
        using var db = Open(); using var tx = db.BeginTransaction();
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_group_delete");
        if (One(db, tx, "SELECT 1 FROM memberships WHERE group_id=$p0 LIMIT 1", id) != null)
            throw StoreFault.Conflict("请先移除组成员。");
        CheckRevision(Run(db, tx, "DELETE FROM vpn_groups WHERE id=$p0 AND revision=$p1", id, revision));
        Audit(db, tx, actor, "group.delete", groupId, TargetFields(groupId));
        CommitWithActivities(tx);
    }

    private static void ProtectLastAdmin(SqliteConnection db, SqliteTransaction tx, long id)
    {
        if (One(db, tx, "SELECT 1 FROM users WHERE id=$p0 AND role='Admin' AND enabled=1", id) != null &&
            One(db, tx, "SELECT 1 FROM users WHERE id<>$p0 AND role='Admin' AND enabled=1 LIMIT 1", id) == null)
            throw StoreFault.Conflict("必须保留至少一个启用的管理员。");
    }
    public UserInfo SaveUser(string? userId, UserRequest input, string actor, string? sessionCookie = null,
        Func<long, string, bool>? stageEmailPassword = null)
    {
        string username = CleanName(input.Username);
        if (input.Role is not ("Admin" or "User")) throw StoreFault.Invalid("角色无效。");
        if (input.GroupIds is null || input.GroupIds.Length > 256) throw StoreFault.Invalid("所属组无效。");
        var groups = input.GroupIds.Select(Id).ToHashSet();
        var requestedEmail = string.IsNullOrWhiteSpace(input.Email) ? null : NormalizeEmail(input.Email);
        string? hash = null;
        if (userId == null || input.Password != null)
        {
            var password = input.Password;
            if (!CredentialHash.AcceptsInput(password)) throw PasswordPolicyFailure();
            if (userId != null && (!input.Confirmed || string.IsNullOrWhiteSpace(input.Reason) || input.Reason.Length > 256))
                throw StoreFault.Invalid("重置口令需要二次确认并填写原因。");
            hash = CredentialHash.Encode(password);
        }
        var id = userId is null ? ids.NewId() : Id(userId);
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_user_create", "vpn_user_profile", "vpn_user_set_access", "vpn_user_set_enabled",
            "vpn_user_reset_password", "vpn_admin_create", "vpn_admin_profile", "vpn_admin_set_access", "vpn_admin_set_enabled",
            "vpn_admin_reset_password", "vpn_user_set_role", "vpn_user_create_notify", "vpn_user_profile_notify",
            "vpn_user_set_access_notify", "vpn_user_reset_password_notify", "vpn_admin_create_notify", "vpn_admin_profile_notify",
            "vpn_admin_set_access_notify", "vpn_admin_reset_password_notify");
        // 哈希计算在事务外完成。提交前读取最新策略，避免并发改规则时写入已经不合规的口令。
        if (hash != null) ValidateUserPassword(input.Password, ReadPasswordPolicy(db, tx));
        if (One(db, tx, "SELECT 1 FROM users WHERE username=$p0 AND id<>$p1", username, id) != null)
            throw StoreFault.Conflict("账号已存在。");
        var previous = userId == null ? null : Rows(db, tx, $"SELECT {UserColumns} FROM users u WHERE u.id=$p0", ReadUser, id).SingleOrDefault();
        string? email = input.Email is null ? previous?.Email : requestedEmail;
        bool allowMultiLogin = input.AllowMultiLogin ?? previous?.AllowMultiLogin ?? true;
        bool allowIntra = input.AllowIntraGroupAccess ?? previous?.AllowIntraGroupAccess ?? true;
        bool allowCross = input.AllowCrossGroupAccess ?? previous?.AllowCrossGroupAccess ?? true;
        bool groupsChanged = previous == null || !groups.SetEquals(previous.GroupIds.Select(Id));
        CheckMcpUserFields(previous,input,email,groupsChanged);
        if (userId == null)
            Run(db, tx, """
                INSERT INTO users(id,username,role,enabled,password_hash,revision,allow_multi_login,email,
                    allow_intra_group_access,allow_cross_group_access)
                VALUES($p0,$p1,$p2,$p3,$p4,1,$p5,$p6,$p7,$p8)
                """, id, username, input.Role, input.Enabled, hash, allowMultiLogin, email, allowIntra, allowCross);
        else
        {
            if (input.Role != "Admin" || !input.Enabled) ProtectLastAdmin(db, tx, id);
            // 管理修订保护每次保存。只有凭据、身份或成员资格真正变更时才撤销在线授权。
            bool accessChanged = groupsChanged || hash != null || previous?.Username != username ||
                previous.Role != input.Role || previous.Enabled != input.Enabled;
            CheckRevision(Run(db, tx, """
                UPDATE users SET username=$p0,role=$p1,enabled=$p2,password_hash=coalesce($p3,password_hash),
                    allow_multi_login=$p4,vpn_auth_revision=CASE WHEN $p5 THEN revision+1 ELSE vpn_auth_revision END,
                    email=$p8,allow_intra_group_access=$p9,allow_cross_group_access=$p10,revision=revision+1
                WHERE id=$p6 AND revision=$p7
                """, username, input.Role, input.Enabled, hash, allowMultiLogin, accessChanged, id, input.Revision, email, allowIntra, allowCross));
            if (accessChanged) Run(db, tx, "DELETE FROM admin_sessions WHERE user_id=$p0", id);
        }
        if (groupsChanged)
        {
            // 只增删变化的组，保留其他组内已配置的静态地址。
            var previousGroups = previous?.GroupIds.Select(Id).ToHashSet() ?? [];
            // 退组后仍用账号管理修订保留已退役的最大绑定版本，避免重新入组时旧编辑命中新绑定。
            int bindingRevision = previous == null ? 0 : checked(previous.Revision + 1);
            foreach (var removed in previousGroups.Except(groups))
            {
                var retiredRevision = (long)One(db,tx,"""
                    DELETE FROM memberships WHERE user_id=$p0 AND group_id=$p1 RETURNING static_ipv4_revision
                    """,id,removed)!;
                bindingRevision = Math.Max(bindingRevision,checked((int)retiredRevision));
            }
            if (previous != null && bindingRevision > previous.Revision + 1)
                Run(db,tx,"UPDATE users SET revision=$p0 WHERE id=$p1",bindingRevision,id);
            foreach (var group in groups.Except(previousGroups))
            {
                if (One(db, tx, "SELECT 1 FROM vpn_groups WHERE id=$p0", group) == null) throw StoreFault.Invalid("所属组不存在。");
                Run(db,tx,"INSERT INTO memberships(user_id,group_id,static_ipv4_revision) VALUES($p0,$p1,$p2)",
                    id,group,bindingRevision);
            }
        }
        var result = Rows(db, tx, $"SELECT {UserColumns} FROM users u WHERE u.id=$p0", ReadUser, id).Single();
        var fields = TargetFields(result.Id);
        fields["revision"] = result.Revision.ToString();
        string target = result.Id;
        void AuditFlag(string key, bool? oldValue, bool value)
        {
            if (oldValue == value) return;
            fields[key] = value ? "true" : "false";
            target += $" {key}={fields[key]}";
        }
        AuditFlag("allowMultiLogin", previous?.AllowMultiLogin, allowMultiLogin);
        AuditFlag("allowIntraGroupAccess", previous?.AllowIntraGroupAccess, allowIntra);
        AuditFlag("allowCrossGroupAccess", previous?.AllowCrossGroupAccess, allowCross);
        long auditId = Audit(db, tx, actor, userId == null ? "user.create" : "user.update", target, fields);
        if (userId != null && hash != null) Audit(db, tx, actor, "user.reset-password", id + " " + input.Reason!.Trim(), TargetFields(result.Id));
        string notificationStatus;
        long? notificationId = null;
        if (!input.SendEmail) notificationStatus = "skipped";
        else if (email == null) notificationStatus = "no-email";
        else
        {
            // 修订号会随每次保存变化。只比较业务值，同一次保存（含重置密码）最多入队一封。
            string[] changes = previous == null ? [] : UserEmailChanges(previous, result, groupsChanged, hash != null);
            if (previous == null || changes.Length > 0)
            {
                int authRevision = Convert.ToInt32(One(db, tx, "SELECT vpn_auth_revision FROM users WHERE id=$p0", id));
                long? mailId = TryQueueUserEmail(db, tx, auditId, previous == null ? "userCreated" : "userUpdated",
                    email, result.Username, changes, result.Id, authRevision, input.Password != null);
                notificationId = mailId;
                notificationStatus = mailId.HasValue ? "queued" : "unconfigured";
                // 明文仅在 API 进程内短时交接。登记发生在提交前，工作线程永远看不到尚未交接的可投递行。
                if (mailId is long pendingId && input.Password is string password && stageEmailPassword?.Invoke(pendingId, password) != true)
                {
                    Run(db, tx, "UPDATE email_messages SET status='failed',error='EMAIL_PASSWORD_UNAVAILABLE' WHERE id=$p0", pendingId);
                    notificationStatus = "password-unavailable";
                }
            }
            else notificationStatus = "unchanged";
        }
        CommitWithActivities(tx);
        return result with { EmailNotificationQueued = notificationStatus == "queued", EmailNotificationStatus = notificationStatus,
            EmailNotificationId = notificationId?.ToString(System.Globalization.CultureInfo.InvariantCulture) };
    }

    private static string[] UserEmailChanges(UserInfo previous, UserInfo current, bool groupsChanged, bool passwordReset)
    {
        // 邮件只列变更项，不带入口令、重置原因、旧邮箱和组内访问策略。
        var changes = new List<string>();
        if (previous.Username != current.Username) changes.Add("账号名称");
        if (previous.Email != current.Email) changes.Add("邮箱地址");
        if (previous.Role != current.Role) changes.Add("账号角色");
        if (previous.Enabled != current.Enabled) changes.Add(current.Enabled ? "账号已启用" : "账号已停用");
        if (previous.AllowMultiLogin != current.AllowMultiLogin) changes.Add("多端登录设置");
        if (previous.AllowIntraGroupAccess != current.AllowIntraGroupAccess) changes.Add("组内互访设置");
        if (previous.AllowCrossGroupAccess != current.AllowCrossGroupAccess) changes.Add("跨组访问设置");
        if (groupsChanged) changes.Add("所属用户组");
        if (passwordReset) changes.Add("登录密码已重置");
        return changes.ToArray();
    }
    public void DeleteUser(string userId, int revision, string actor, string? sessionCookie = null)
    {
        var id = Id(userId);
        using var db = Open(); using var tx = db.BeginTransaction();
        string scope = (One(db,tx,"SELECT role FROM users WHERE id=$p0",id) as string) == "Admin" ? "vpn_admin_delete" : "vpn_user_delete";
        RequireAdmin(db, tx, actor, sessionCookie, scope);
        ProtectLastAdmin(db, tx, id);
        CheckRevision(Run(db, tx, "DELETE FROM users WHERE id=$p0 AND revision=$p1", id, revision));
        Audit(db, tx, actor, "user.delete", userId, TargetFields(userId));
        CommitWithActivities(tx);
    }
}
