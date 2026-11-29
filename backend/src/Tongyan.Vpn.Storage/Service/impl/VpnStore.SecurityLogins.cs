using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static SecurityLoginRule ReadSecurityLoginRule(SqliteConnection db, SqliteTransaction? tx) =>
        Rows(db, tx, "SELECT account_threshold,source_threshold,revision FROM security_login_rule WHERE id=1",
            row => new SecurityLoginRule(row.GetInt32(0), row.GetInt32(1), row.GetInt32(2))).Single();

    public SecurityLoginRule GetSecurityLoginRule()
    {
        using var db = Open();
        return ReadSecurityLoginRule(db, null);
    }

    public SecurityLoginRule SaveSecurityLoginRule(SecurityLoginRule input, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        if (input.AccountThreshold is < 1 or > SecurityLoginRule.MaxThreshold ||
            input.SourceThreshold is < 1 or > SecurityLoginRule.MaxThreshold || input.Revision < 1)
            throw StoreFault.Invalid("请输入有效的账号与来源 IP 登录失败次数和配置版本。");

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        var current = ReadSecurityLoginRule(db, tx);
        if (input.Revision != current.Revision) throw StoreFault.Conflict("异常登录规则已变更，请刷新后重试。");
        if (input == current)
        {
            tx.Commit();
            return current;
        }
        var saved = input with { Revision = checked(current.Revision + 1) };
        Run(db, tx, "UPDATE security_login_rule SET account_threshold=$p0,source_threshold=$p1,revision=$p2 WHERE id=1",
            saved.AccountThreshold, saved.SourceThreshold, saved.Revision);
        Audit(db, tx, actor, "security.login_rule.update", FormattableString.Invariant(
            $"revision={saved.Revision} accountThreshold={saved.AccountThreshold} sourceThreshold={saved.SourceThreshold}"),
            new Dictionary<string, string> { ["revision"] = saved.Revision.ToString(CultureInfo.InvariantCulture) });
        CommitWithActivities(tx);
        return saved;
    }

    private static void RecordSecurityLoginFailure(SqliteConnection db, SqliteTransaction tx, long auditId,
        string username, string? sourceIp, string reason, string? accountLockedUntil, string? sourceLockedUntil)
    {
        // 账号已按长度限制。逐 Unicode 码点替换控制和格式字符，此方法不接收口令或请求原文。
        Span<char> displayName = stackalloc char[username.Length];
        int length = 0;
        foreach (var rune in username.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format)
                displayName[length++] = '\uFFFD';
            else
                length += rune.EncodeToUtf16(displayName[length..]);
        }
        Run(db, tx, """
            INSERT INTO auth_login_failures(audit_id,username,source_ip,reason_code,account_locked_until,source_locked_until)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5)
            """, auditId, new string(displayName[..length]), sourceIp, reason, accountLockedUntil, sourceLockedUntil);
    }

    public Page<SecurityLoginFailure> ListSecurityLoginFailures(string? username, string? ip, string? entry,
        DateTimeOffset? from, DateTimeOffset? to, int page, int pageSize)
    {
        var (limit, offset) = Slice(page, pageSize);
        if (username is { Length: > 64 } || username?.Any(char.IsControl) == true)
            throw StoreFault.Invalid("用户名搜索条件无效。");
        if (from >= to) throw StoreFault.Invalid("开始时间必须早于结束时间。");
        string? ipFilter = null;
        if (!string.IsNullOrWhiteSpace(ip))
            ipFilter = SecurityIpAddress.TryNormalize(ip, out var normalized)
                ? normalized : throw StoreFault.Invalid("请输入完整的 IPv4 或 IPv6 地址。");
        var action = entry?.Trim() switch
        {
            null or "" => null,
            "admin" => "admin.login.denied",
            "vpn" => "vpn.login.denied",
            _ => throw StoreFault.Invalid("登录入口无效。")
        };

        // 旧审计缺少来源和失败细节，保留可知字段。新明细的生命周期与对应可靠审计一致。
        const string name = "coalesce(f.username,nullif(a.actor,'unknown'))";
        const string filtered = $"""
            FROM audit a LEFT JOIN auth_login_failures f ON f.audit_id=a.id
            WHERE a.action IN ('admin.login.denied','vpn.login.denied')
                AND ($p0='' OR instr(lower({name}),lower($p0))>0)
                AND ($p1 IS NULL OR f.source_ip=$p1)
                AND ($p2 IS NULL OR a.action=$p2)
                AND ($p3 IS NULL OR a.occurred_utc >= $p3)
                AND ($p4 IS NULL OR a.occurred_utc < $p4)
            """;
        object?[] args = [
            username?.Trim() ?? "", ipFilter, action, from?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            to?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture), limit, offset
        ];
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        var total = (long)One(db, tx, $"SELECT count(*) {filtered}", args[..5])!;
        var entries = Rows(db, tx, $"""
            SELECT a.id,a.occurred_utc,a.action,{name},f.source_ip,coalesce(f.reason_code,'login_denied'),
                f.account_locked_until,f.source_locked_until
            {filtered}
            ORDER BY a.occurred_utc DESC,a.id DESC LIMIT $p5 OFFSET $p6
            """, row => new SecurityLoginFailure(Key(row, 0), row.GetDateTimeOffset(1),
                row.GetString(2) == "admin.login.denied" ? "admin" : "vpn",
                row.IsDBNull(3) ? null : row.GetString(3), row.IsDBNull(4) ? null : row.GetString(4), row.GetString(5),
                row.IsDBNull(6) ? null : row.GetDateTimeOffset(6), row.IsDBNull(7) ? null : row.GetDateTimeOffset(7)), args);
        return new(entries, total, page, pageSize);
    }
}
