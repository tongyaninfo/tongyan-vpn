using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private const string SyslogColumns = "enabled,protocol,host,port,ignore_ssl_errors,revision";
    private static SyslogSettings ReadSyslogSettings(SqliteDataReader r) =>
        new(r.GetBoolean(0), r.GetString(1), r.GetString(2), r.GetInt32(3), r.GetBoolean(4), r.GetInt32(5));

    public SyslogSettings GetSyslogSettings()
    {
        using var db = Open();
        return Rows(db, null, $"SELECT {SyslogColumns} FROM syslog_settings WHERE id=1", ReadSyslogSettings).Single();
    }

    private static SyslogSettings NormalizeSyslog(SyslogSettings input)
    {
        var protocol = input.Protocol?.Trim().ToLowerInvariant();
        if (protocol is not ("udp" or "tcp" or "tls" or "relp") || input.Port is < 1 or > 65535)
            throw StoreFault.Invalid("Syslog 协议或端口无效。");
        return input with { Protocol = protocol, Host = NormalizeHost(input.Host, input.Enabled, "Syslog"), IgnoreSslErrors = protocol == "tls" && input.IgnoreSslErrors };
    }

    // SMTP 和 Syslog 分开配置主机与端口，因此这里只接受纯主机。
    private static string NormalizeHost(string? value, bool required, string purpose)
    {
        string host = (value ?? "").Trim();
        if (host.Length > 253 || (host.Length == 0 && required))
            throw StoreFault.Invalid($"请输入有效的 {purpose} 主机。");
        if (host.Length > 0)
        {
            if (host.Contains('%') || host.StartsWith('[') || host.EndsWith(']'))
                throw StoreFault.Invalid("目标地址须填写域名或不带方括号与区域标识的 IP。");
            if (IPAddress.TryParse(host, out var ip))
            {
                if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && host != ip.ToString())
                    throw StoreFault.Invalid("IPv4 地址须使用点分十进制格式。");
                host = ip.ToString();
            }
            else
            {
                if (host.All(c => char.IsAsciiDigit(c) || c == '.') || host.EndsWith("..", StringComparison.Ordinal))
                    throw StoreFault.Invalid($"{purpose} 主机格式无效。");
                try { host = new IdnMapping().GetAscii(host.TrimEnd('.')).ToLowerInvariant(); }
                catch (ArgumentException) { throw StoreFault.Invalid($"{purpose} 域名无效。"); }
                if (host.Length is 0 or > 253 || host.Split('.').Any(label => label.Length is 0 or > 63 ||
                    label[0] == '-' || label[^1] == '-' || label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
                    throw StoreFault.Invalid($"{purpose} 域名无效。");
            }
        }
        return host;
    }

    // 主机已规范化，分隔符不可能出现在任何字段中，严格校验证书与忽略错误属于不同目的地。
    private static string Destination(SyslogSettings settings) =>
        $"{settings.Protocol}|{settings.Host}|{settings.Port}|{(settings.IgnoreSslErrors ? 1 : 0)}";

    public SyslogSettings SaveSyslogSettings(SyslogSettings input, string actor, string cookie)
    {
        var settings = NormalizeSyslog(input);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, "vpn_syslog_configure");
        var previous = Rows(db, tx, $"SELECT {SyslogColumns} FROM syslog_settings WHERE id=1", ReadSyslogSettings).Single();
        if (previous.Revision != settings.Revision) throw StoreFault.Conflict("Syslog 配置已变更，请刷新后重试。");
        if (previous == settings) { tx.Commit(); return previous; }
        var result = settings with { Revision = checked(previous.Revision + 1) };
        var fields = new Dictionary<string, string>
        {
            ["revision"] = result.Revision.ToString(CultureInfo.InvariantCulture),
            ["protocol"] = settings.Protocol,
            ["port"] = settings.Port.ToString(CultureInfo.InvariantCulture)
        };
        Run(db, tx, """
            UPDATE syslog_settings SET enabled=$p0,protocol=$p1,host=$p2,port=$p3,ignore_ssl_errors=$p4,
                revision=$p5,effective_ticks=$p6,destination=$p7
                WHERE id=1
            """, result.Enabled, result.Protocol, result.Host, result.Port, result.IgnoreSslErrors, result.Revision,
                DateTimeOffset.UtcNow.UtcTicks, Destination(result));
        string action = (previous.Enabled, result.Enabled) switch
        {
            (false, true) => "syslog.enabled",
            (true, false) => "syslog.disabled",
            _ => "syslog.changed"
        };
        // 关闭事件留在可靠审计中，不能在管理员关闭发送后继续向旧目标联网。
        Audit(db, tx, actor, action, $"revision={result.Revision} protocol={result.Protocol} host={result.Host} port={result.Port} ignoreSslErrors={result.IgnoreSslErrors}", fields);
        if (result.IgnoreSslErrors && (!previous.IgnoreSslErrors || previous.Host != result.Host || previous.Port != result.Port || !previous.Enabled && result.Enabled))
            Audit(db, tx, actor, "syslog.tls.unverified", $"revision={result.Revision}", fields);
        CommitWithActivities(tx);
        return result;
    }

    public SyslogStatus GetSyslogStatus()
    {
        using var db = OpenOutbox();
        PruneSyslogIfExpired(db);
        using var tx = db.BeginTransaction(deferred: true);
        var status = Rows(db, tx, """
            SELECT (SELECT COUNT(*) FROM syslog_outbox WHERE enabled=1 AND destination=s.destination),
                (SELECT COUNT(*) FROM syslog_outbox WHERE enabled=0 OR destination<>s.destination),
                (SELECT MIN(occurred_ticks) FROM syslog_outbox),last_stage,last_success_utc,last_error,failures,retries,dropped,s.enabled
            FROM syslog_delivery_state s WHERE id=1
            """, r => new SyslogStatus(r.GetInt64(0), r.GetInt64(1), r.IsDBNull(2) ? null : new DateTimeOffset(r.GetInt64(2), TimeSpan.Zero),
                r.IsDBNull(3) ? null : r.GetString(3), r.IsDBNull(4) ? null : r.GetDateTimeOffset(4), r.IsDBNull(5) ? null : r.GetString(5),
                r.GetInt64(6), r.GetInt64(7), JsonSerializer.Deserialize<long[]>(r.GetString(8))!) { Enabled = r.GetBoolean(9) }).Single();
        tx.Commit();
        return status;
    }

    public void FailSyslog(SyslogSettings settings, SyslogEnvelope item, string errorCode)
    {
        using var db = OpenOutbox();
        Run(db, null, """
            UPDATE syslog_delivery_state SET last_error=$p0,failures=failures+1,outage_start=coalesce(outage_start,$p2),last_failed_id=$p3
            WHERE id=1 AND enabled=1 AND revision=$p1
            """, SafeSyslogCode(errorCode), settings.Revision, Now(), Id(item.EventId));
    }

    public void BeginSyslogAttempt(SyslogSettings settings, SyslogEnvelope item)
    {
        using var db = OpenOutbox();
        // 同一个已失败的事件再次尝试才算重试；新事件或手工测试不产生重试计数。
        const string filter = " WHERE id=1 AND enabled=1 AND revision=$p0 AND last_failed_id=$p1";
        var id = Id(item.EventId);
        if (One(db, null, "SELECT 1 FROM syslog_delivery_state" + filter, settings.Revision, id) != null)
            Run(db, null, "UPDATE syslog_delivery_state SET retries=retries+1" + filter, settings.Revision, id);
    }

    public void RecordSyslogTestSuccess(SyslogSettings settings, string stage)
    {
        using var db = OpenOutbox();
        Run(db, null, """
            UPDATE syslog_delivery_state SET last_stage=$p0,last_success_utc=$p1,
                last_error=CASE WHEN failures=0 THEN NULL ELSE last_error END
            WHERE id=1 AND enabled=1 AND revision=$p2
            """, SafeSyslogCode(stage), Now(), settings.Revision);
    }

    public void RecordSyslogTestFailure(SyslogSettings settings, string errorCode)
    {
        using var db = OpenOutbox();
        Run(db, null, "UPDATE syslog_delivery_state SET last_error=$p0 WHERE id=1 AND enabled=1 AND revision=$p1 AND failures=0",
            SafeSyslogCode(errorCode), settings.Revision);
    }

    private static string SafeSyslogCode(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_') ? value : "unknown";
}
