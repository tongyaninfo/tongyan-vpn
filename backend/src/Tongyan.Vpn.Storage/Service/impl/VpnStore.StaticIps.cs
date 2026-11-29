using System.Buffers.Binary;
using System.Net;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public const int StaticIpTransferLimit = 10_000;
    private const string MemberTables = "memberships m JOIN users u ON u.id=m.user_id JOIN vpn_groups g ON g.id=m.group_id";
    private const string StaticIpColumns = "u.id,u.username,g.id,g.name,g.address_pool,m.static_ipv4_offset,m.static_ipv4_revision";
    private const string StaticIpFilter = """
        m.static_ipv4_offset IS NOT NULL AND ($p0 IS NULL OR m.group_id=$p0)
        AND ($p1='' OR instr(lower(u.username),lower($p1))>0 OR instr(static_ip(g.address_pool,m.static_ipv4_offset),$p1)>0)
        """;

    // 以整个 CIDR 的主机号为单位；/23 的上一段 .255 和下一段 .0 都可能是合法主机。
    private static int StaticIpOffset(string pool, string address)
    {
        if (!GroupNetworkInput.IsAddress(address))
            throw StoreFault.Invalid("请填写完整、规范的 IPv4 地址。");
        var (start, end) = PoolRange(pool);
        uint value = BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(address).GetAddressBytes());
        if (value < start + 2 || value >= end)
            throw StoreFault.Invalid("地址须在用户组的可分配范围内，请避开网络地址、网关和广播地址。");
        return checked((int)(value - start));
    }

    private static string StaticIpAddress(string pool, int offset)
    {
        var (start, end) = PoolRange(pool);
        if (offset < 2 || (uint)offset >= end - start) throw StoreFault.Invalid("主机号超出用户组的可分配范围。");
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, start + (uint)offset);
        return new IPAddress(bytes).ToString();
    }

    private static StaticIpInfo ReadStaticIp(SqliteDataReader r) =>
        new(Key(r, 0), r.GetString(1), Key(r, 2), r.GetString(3), r.GetString(4), StaticIpAddress(r.GetString(4), r.GetInt32(5)), r.GetInt32(6));

    private static long? OptionalStaticIpId(string? id) => string.IsNullOrEmpty(id) ? null : Id(id);
    private static string StaticIpSearch(string? value) =>
        value is { Length: > 128 } || value?.Any(char.IsControl) == true ? throw StoreFault.Invalid("搜索条件无效。") : value?.Trim() ?? "";

    private static Page<T> StaticIpPage<T>(SqliteConnection db, SqliteTransaction tx, string tables, string columns,
        string filter, string order, Func<SqliteDataReader, T> map, long? id, string search, int page, int pageSize)
    {
        var (limit, offset) = Slice(page, pageSize);
        long total = (long)One(db, tx, $"SELECT count(*) FROM {tables} WHERE {filter}", id, search)!;
        var rows = Rows(db, tx, $"SELECT {columns} FROM {tables} WHERE {filter} ORDER BY {order} LIMIT $p2 OFFSET $p3",
            map, id, search, limit, offset);
        return new(rows, total, page, pageSize);
    }

    public Page<StaticIpInfo> ListStaticIps(string? groupId, string? search, int page, int pageSize)
    {
        using var db = Open();
        db.CreateFunction<string, int, string>("static_ip", StaticIpAddress, isDeterministic: true);
        using var tx = db.BeginTransaction(deferred: true);
        return StaticIpPage(db, tx, MemberTables, StaticIpColumns, StaticIpFilter, "g.name,u.username", ReadStaticIp,
            OptionalStaticIpId(groupId), StaticIpSearch(search), page, pageSize);
    }

    public Page<StaticIpOption> ListStaticIpUsers(string? groupId, string? search, int page, int pageSize)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: true);
        const string filter = """
            ($p0 IS NULL OR EXISTS(SELECT 1 FROM memberships m WHERE m.user_id=u.id AND m.group_id=$p0))
            AND instr(lower(u.username),lower($p1))>0
            """;
        return StaticIpPage(db, tx, "users u", "u.id,u.username", filter, "u.username",
            r => new StaticIpOption(Key(r, 0), r.GetString(1)), OptionalStaticIpId(groupId), StaticIpSearch(search), page, pageSize);
    }

    public Page<StaticIpOption> ListStaticIpGroups(string? userId, string? search, int page, int pageSize)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: true);
        const string filter = """
            ($p0 IS NULL OR EXISTS(SELECT 1 FROM memberships m WHERE m.group_id=g.id AND m.user_id=$p0))
            AND instr(lower(g.name),lower($p1))>0
            """;
        return StaticIpPage(db, tx, "vpn_groups g", "g.id,g.name,g.address_pool", filter, "g.name",
            r => new StaticIpOption(Key(r, 0), r.GetString(1), r.GetString(2)), OptionalStaticIpId(userId), StaticIpSearch(search), page, pageSize);
    }

    public IReadOnlyList<StaticIpInfo> ExportStaticIps(string? groupId, string? search, string actor, string? sessionCookie = null)
    {
        using var db = Open();
        db.CreateFunction<string, int, string>("static_ip", StaticIpAddress, isDeterministic: true);
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_static_ip_export");
        var rows = Rows(db, tx, $"SELECT {StaticIpColumns} FROM {MemberTables} WHERE {StaticIpFilter} ORDER BY g.name,u.username LIMIT $p2",
            ReadStaticIp, OptionalStaticIpId(groupId), StaticIpSearch(search), StaticIpTransferLimit + 1);
        if (rows.Count > StaticIpTransferLimit) throw StoreFault.Invalid($"单次最多导出 {StaticIpTransferLimit} 条，请缩小筛选范围。");
        Audit(db, tx, actor, "static-ip.export", $"count={rows.Count}");
        CommitWithActivities(tx);
        return rows;
    }

    private sealed record StaticIpMember(long User, string Username, long Group, string GroupName, string Pool, int? Offset, int Revision);
    private static StaticIpMember GetStaticIpMember(SqliteConnection db, SqliteTransaction tx, string filter, object first, object second) =>
        Rows(db, tx, $"SELECT {StaticIpColumns} FROM {MemberTables} WHERE {filter}",
            r => new StaticIpMember(r.GetInt64(0), r.GetString(1), r.GetInt64(2), r.GetString(3), r.GetString(4),
                r.IsDBNull(5) ? null : r.GetInt32(5), r.GetInt32(6)), first, second).SingleOrDefault()
            ?? throw StoreFault.Invalid("找不到对应的用户和用户组成员关系。");

    private static void CheckStaticLease(SqliteConnection db, SqliteTransaction tx, long user, long group, string address)
    {
        // 改池后旧隧道会继续持有原地址；所有权按用户和组两者核对，不能只比对组名称。
        if (One(db, tx, """
            SELECT 1 FROM leases l JOIN tunnel_history h ON h.id=l.session_id
            WHERE l.address=$p0 AND (h.user_id IS NOT $p1 OR h.policy_group_id IS NOT $p2)
            """, address, user.ToString(System.Globalization.CultureInfo.InvariantCulture), group) != null)
            throw StoreFault.Conflict($"地址 {address} 正由其他连接使用。");
    }

    private static void SetStaticIp(SqliteConnection db, SqliteTransaction tx, StaticIpMember member, int offset)
    {
        if (One(db, tx, "SELECT 1 FROM memberships WHERE group_id=$p0 AND static_ipv4_offset=$p1 AND user_id<>$p2",
            member.Group, offset, member.User) != null)
            throw StoreFault.Conflict("该地址已绑定给组内其他用户。");
        Run(db, tx, "UPDATE memberships SET static_ipv4_offset=$p0,static_ipv4_revision=static_ipv4_revision+1 WHERE user_id=$p1 AND group_id=$p2",
            offset, member.User, member.Group);
    }

    public StaticIpInfo SaveStaticIp(StaticIpRequest input, string actor, string? sessionCookie = null)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_static_ip_set");
        var member = GetStaticIpMember(db, tx, "m.user_id=$p0 AND m.group_id=$p1", Id(input.UserId), Id(input.GroupId));
        if (input.Revision != (member.Offset.HasValue ? member.Revision : 0))
            throw StoreFault.Conflict("静态 IP 配置已变更，请刷新后再操作。");
        int offset = StaticIpOffset(member.Pool, input.Address);
        CheckStaticLease(db, tx, member.User, member.Group, input.Address);
        SetStaticIp(db, tx, member, offset);
        Audit(db, tx, actor, member.Offset.HasValue ? "static-ip.update" : "static-ip.create",
            $"userId={member.User} groupId={member.Group} address={input.Address}");
        CommitWithActivities(tx);
        return new(input.UserId, member.Username, input.GroupId, member.GroupName, member.Pool, input.Address, member.Revision + 1);
    }

    public void DeleteStaticIp(string userId, string groupId, int revision, string actor, string? sessionCookie = null)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_static_ip_unbind");
        CheckRevision(Run(db, tx, """
            UPDATE memberships SET static_ipv4_offset=NULL,static_ipv4_revision=static_ipv4_revision+1
            WHERE user_id=$p0 AND group_id=$p1 AND static_ipv4_revision=$p2 AND static_ipv4_offset IS NOT NULL
            """, Id(userId), Id(groupId), revision));
        Audit(db, tx, actor, "static-ip.delete", $"userId={userId} groupId={groupId}");
        CommitWithActivities(tx);
    }

    public int ImportStaticIps(IReadOnlyList<StaticIpImportRow> rows, string actor, string? sessionCookie = null)
    {
        if (rows.Count is 0 or > StaticIpTransferLimit)
            throw StoreFault.Invalid($"单次导入应包含 1–{StaticIpTransferLimit} 条配置。");
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, sessionCookie, "vpn_static_ip_import");
        var members = new HashSet<(long User, long Group)>();
        var addresses = new HashSet<(long Group, int Offset)>();
        var changes = new List<(int Line, StaticIpMember Member, int Offset)>();
        foreach (var row in rows)
        {
            try
            {
                var member = GetStaticIpMember(db, tx, "u.username=$p0 AND g.name=$p1", row.Username, row.GroupName);
                var offset = StaticIpOffset(member.Pool, row.Address);
                if (!members.Add((member.User, member.Group))) throw StoreFault.Invalid("文件中重复配置了同一用户和组。");
                if (!addresses.Add((member.Group, offset))) throw StoreFault.Invalid("文件中重复使用了同一个静态 IP。");
                CheckStaticLease(db, tx, member.User, member.Group, row.Address);
                if (offset != member.Offset) changes.Add((row.Line, member, offset));
            }
            catch (StoreFault fault) { throw new StoreFault(fault.Status, fault.Code, $"第 {row.Line} 行：{fault.Message}"); }
        }
        // 先释放本批将改动的保留项，使两名用户能在同一批次交换未被占用的地址。
        foreach (var (_, member, _) in changes)
            if (member.Offset.HasValue)
                Run(db, tx, "UPDATE memberships SET static_ipv4_offset=NULL WHERE user_id=$p0 AND group_id=$p1", member.User, member.Group);
        foreach (var (line, member, offset) in changes)
        {
            try { SetStaticIp(db, tx, member, offset); }
            catch (StoreFault fault) { throw new StoreFault(fault.Status, fault.Code, $"第 {line} 行：{fault.Message}"); }
        }
        Audit(db, tx, actor, "static-ip.import", $"count={rows.Count} changed={changes.Count}");
        CommitWithActivities(tx);
        return rows.Count;
    }

    private static void RebaseStaticIps(SqliteConnection db, SqliteTransaction tx, long group, string pool)
    {
        var rows = Rows(db, tx, $"SELECT {StaticIpColumns} FROM {MemberTables} WHERE m.group_id=$p0 AND m.static_ipv4_offset IS NOT NULL",
            ReadStaticIp, group);
        foreach (var row in rows)
        {
            try
            {
                string address = StaticIpAddress(pool, StaticIpOffset(row.AddressPool, row.Address));
                CheckStaticLease(db, tx, Id(row.UserId), group, address);
            }
            catch (StoreFault fault)
            {
                throw StoreFault.Conflict($"用户 {row.Username} 的静态 IP {row.Address} 无法迁入新地址池。{fault.Message}");
            }
        }
        // 使修改网段前打开的配置表单失效，防止它覆盖已迁移的地址。
        Run(db, tx, "UPDATE memberships SET static_ipv4_revision=static_ipv4_revision+1 WHERE group_id=$p0 AND static_ipv4_offset IS NOT NULL", group);
    }
}
