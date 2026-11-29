using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private static readonly Dictionary<string, string> EmailTitles = new(StringComparer.Ordinal)
    {
        ["loginSuccess"] = "登录成功", ["loginFailure"] = "登录失败", ["lock"] = "认证封禁",
        ["unlock"] = "认证解封", ["test"] = "测试邮件", ["userCreated"] = "账号已创建", ["userUpdated"] = "账号资料已更新"
    };

    private static bool EmailRuleEnabled(EmailSettings settings, string kind, EmailEventContext context) =>
        settings.Enabled && kind switch
        {
            "loginSuccess" => settings.LoginSuccess && (context.Entry == "vpn" ? settings.VpnLogins : settings.AdminLogins),
            "loginFailure" => settings.LoginFailure && (context.Entry == "vpn" ? settings.VpnLogins : settings.AdminLogins),
            "lock" => settings.Lock,
            "unlock" => settings.Unlock,
            _ => false
        };

    private static bool SmtpConfigured(EmailSettings settings) =>
        settings.Host.Length > 0 && settings.SenderEmail.Length > 0 &&
        (settings.Username.Length == 0 || settings.HasAuthorizationCode);

    private long InsertEmail(SqliteConnection db, SqliteTransaction tx, long auditId, string kind,
        string recipient, EmailSettings settings, EmailEventContext context, long now, long due, string status = "pending")
    {
        var id = ids.NewId();
        var title = (status == "suppressed" ? null : context.GetVpnLoginTitle(kind)) ?? EmailTitles[kind];
        var subject = string.IsNullOrWhiteSpace(settings.SubjectPrefix) ? title : settings.SubjectPrefix + " " + title;
        Run(db, tx, """
            INSERT INTO email_messages(id,audit_id,kind,status,recipient,subject,prefix,context,occurred,due)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8,$p9)
            """, id, auditId, kind, status, recipient, subject, settings.SubjectPrefix, JsonSerializer.Serialize(context), now, due);
        return id;
    }

    private long? TryQueueUserEmail(SqliteConnection db, SqliteTransaction tx, long auditId, string kind,
        string recipient, string username, string[] changes, string userId, int authRevision, bool includesNewPassword)
    {
        if (kind is not ("userCreated" or "userUpdated")) throw new ArgumentException("无效用户通知类型。", nameof(kind));
        var settings = ReadEmailSettings(db, tx);
        if (!SmtpConfigured(settings)) return null;
        var now = DateTimeOffset.UtcNow.UtcTicks;
        var catalog = ReadDownloadCatalog(db, tx);
        var groups = Rows(db, tx, """
            SELECT g.name FROM vpn_groups g JOIN memberships m ON m.group_id=g.id
            WHERE m.user_id=$p0 AND g.enabled=1 ORDER BY g.name COLLATE NOCASE,g.id
            """,r => r.GetString(0),Id(userId)).ToArray();
        bool enabled = (long)One(db,tx,"SELECT enabled FROM users WHERE id=$p0",Id(userId))! != 0;
        // 在同一事务内固定用户看到的下载清单，后续配置修改不会改变重试邮件或历史详情。
        var downloads = catalog.ToSettings().Items.Where(item => item.Enabled && item.Url.Length != 0).ToArray();
        var context = new EmailEventContext("admin", username, null, null, null, changes,
            ClientAddress: catalog.Address, GroupNames: groups, IncludesNewPassword: includesNewPassword,
            UserId: userId, UserRevision: authRevision, UserEnabled: enabled, ClientDownloads: downloads);
        return InsertEmail(db, tx, auditId, kind, recipient, settings, context, now, now);
    }

    private void QueueAuthEmail(SqliteConnection db, SqliteTransaction tx, long auditId, string kind, EmailEventContext context,
        DateTimeOffset? occurred = null, string? requestedGroup = null)
    {
        var settings = ReadEmailSettings(db, tx);
        if (!EmailRuleEnabled(settings, kind, context) || !SmtpConfigured(settings)) return;
        // 失败通知只使用数据库中启用的标准组名，客户端未经核实的输入不进入邮件主题。
        if (requestedGroup is { Length: > 0 and <= 64 })
            context = context with { LoginGroupName = (string?)One(db, tx,
                "SELECT name FROM vpn_groups WHERE name=$p0 AND enabled=1", requestedGroup) };
        var now = (occurred ?? DateTimeOffset.UtcNow).UtcTicks;
        foreach (var recipient in settings.Recipients)
        {
            if (kind is "lock" or "unlock")
            {
                InsertEmail(db, tx, auditId, kind, recipient, settings, context, now, now);
                continue;
            }
            // 每个收件人分别计数，发送记录不暴露其他收件人。窗口内只维护一条待发摘要或抑制记录。
            var key = CredentialHash.Digest(JsonSerializer.Serialize(new[] { kind, context.Entry, context.SourceIp,
                kind == "loginSuccess" ? context.Username : null, recipient.ToUpperInvariant() }));
            var window = Rows(db, tx, "SELECT until_tick,repeat_id FROM email_windows WHERE key=$p0 AND until_tick>$p1",
                r => new { End = r.GetInt64(0), Repeat = r.IsDBNull(1) ? (long?)null : r.GetInt64(1) }, key, now).SingleOrDefault();
            if (window == null)
            {
                InsertEmail(db, tx, auditId, kind, recipient, settings, context, now, now);
                var end = now + TimeSpan.FromMinutes(kind == "loginSuccess" ? settings.SuccessMinutes : settings.FailureMinutes).Ticks;
                Run(db, tx, """
                    INSERT INTO email_windows(key,until_tick) VALUES($p0,$p1)
                    ON CONFLICT(key) DO UPDATE SET until_tick=excluded.until_tick,repeat_id=NULL
                    """, key, end);
            }
            else if (window.Repeat == null)
            {
                var id = InsertEmail(db, tx, auditId, kind, recipient, settings, context with
                    { IsSummary = kind == "loginFailure", LastOccurredUtc = new DateTimeOffset(now, TimeSpan.Zero), LoginGroupName = null },
                    now, window.End, kind == "loginFailure" ? "pending" : "suppressed");
                Run(db, tx, "UPDATE email_windows SET repeat_id=$p0 WHERE key=$p1", id, key);
            }
            else
            {
                var raw = (string?)One(db, tx, "SELECT context FROM email_messages WHERE id=$p0", window.Repeat);
                if (raw == null) continue;
                var previous = JsonSerializer.Deserialize<EmailEventContext>(raw)!;
                var combined = previous with { LastOccurredUtc = new DateTimeOffset(now, TimeSpan.Zero),
                    Username = previous.Username == context.Username ? previous.Username : null };
                Run(db, tx, """
                    UPDATE email_messages SET event_count=event_count+1,context=$p0 WHERE id=$p1 AND status IN ('pending','suppressed')
                    """, JsonSerializer.Serialize(combined), window.Repeat);
            }
        }
    }

    public EmailMessageRow QueueTestEmail(EmailTestRequest input, string actor, string cookie)
    {
        var recipient = NormalizeEmail(input.Recipient);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, "vpn_email_test");
        var settings = ReadEmailSettings(db, tx);
        if (input.Revision != settings.Revision) throw StoreFault.Conflict("邮件配置已变更，请刷新后重试。");
        var saved = settings.Recipients.FirstOrDefault(x => x.Equals(recipient, StringComparison.OrdinalIgnoreCase));
        if (saved == null || !SmtpConfigured(settings)) throw StoreFault.Invalid("请先保存可用 SMTP 配置，并选择已保存的一个收件人。");
        var now = DateTimeOffset.UtcNow.UtcTicks;
        var key = "test:" + CredentialHash.Digest(actor);
        if (One(db, tx, "SELECT 1 FROM email_windows WHERE key=$p0 AND until_tick>$p1", key, now) != null)
            throw new StoreFault(429, "EMAIL_TEST_LIMIT", "请在一分钟后再发送测试邮件。");
        Run(db, tx, "INSERT INTO email_windows(key,until_tick) VALUES($p0,$p1) ON CONFLICT(key) DO UPDATE SET until_tick=excluded.until_tick",
            key, now + TimeSpan.FromMinutes(1).Ticks);
        var audit = Audit(db, tx, actor, "email.test.request", $"revision={settings.Revision}");
        var id = InsertEmail(db, tx, audit, "test", saved, settings, new("admin", actor, null, null, null, []), now, now);
        var row = ReadEmailDetail(db, tx, id).Record;
        CommitWithActivities(tx);
        return row;
    }
}
