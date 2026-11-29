using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public void ImportSettingsBackup(SettingsBackupData data, string actor, string cookie, string expectedState,
        string format, string operationId)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        CheckBackupFormat(format);
        if (!Guid.TryParse(operationId, out var id) || id == Guid.Empty) throw StoreFault.Invalid("恢复操作编号无效。");
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie, "vpn_backup_restore");
        ValidateSettingsBackup(data);
        var missing = MissingBackupDownloads(data);
        if (BackupState(db, tx, missing) != expectedState)
            throw StoreFault.Conflict("目标配置或本地安装包已变更，请重新预览后恢复。");
        if (HasBackupReceipt(db, tx, id)) throw StoreFault.Conflict("此恢复操作已经完成。");

        // 只覆盖可迁移的设置。目标 HTTPS 身份、会话审计、流量、邮件历史和清理水位均由原环境持有。
        // 新授权修订高于当前全部账号和历次恢复。短时间内移除后再导回也不能匹配旧的在线授权。
        int generation = checked((int)(long)One(db, tx, """
            SELECT max(revision,coalesce((SELECT max(max(revision,vpn_auth_revision)) FROM users),0),
                coalesce((SELECT max(static_ipv4_revision) FROM memberships),0)) FROM settings WHERE id=1
            """)! + 1);
        CheckRevision(Run(db, tx, """
            UPDATE settings SET title=$p0,vpn_port=$p1,client_host=$p2,revision=$p3 WHERE id=1
            """, CleanTitle(data.Title), data.VpnPort, NormalizeClientHost(data.ClientHost), generation));
        RestoreBackupAccounts(db, tx, data, generation);
        RestoreBackupServices(db, tx, data, missing);
        Audit(db, tx, actor, "settings.backup.restore", $"operationId={id:N}",
            new Dictionary<string,string> { ["requestId"] = id.ToString("N") });
        CommitWithActivities(tx);
    }

    private static void RestoreBackupAccounts(SqliteConnection db, SqliteTransaction tx, SettingsBackupData data, int generation)
    {
        // 删除并重建配置行允许交换名称。保留目标已有的最近登录元数据，所有有效管理会话在事务内统一作废。
        var previousUsers = Rows(db, tx, """
            SELECT id,last_vpn_login_ip,last_vpn_login_utc FROM users
            """, r => (Id: r.GetInt64(0), Ip: r.IsDBNull(1) ? null : r.GetString(1),
                At: r.IsDBNull(2) ? null : r.GetString(2))).ToDictionary(row => row.Id);
        var groupRevisions = Rows(db, tx, "SELECT id,revision FROM vpn_groups",
            r => (Id: r.GetInt64(0), Revision: r.GetInt32(1))).ToDictionary(row => row.Id, row => row.Revision);
        Run(db, tx, "DELETE FROM admin_sessions; DELETE FROM memberships; DELETE FROM users; DELETE FROM vpn_groups;");
        foreach (var g in data.Groups)
        {
            long id = Id(g.Id);
            // 已删除过的组也可能留有策略快照；按复合主键取末次修订，无须遍历整张历史表。
            var archived = One(db, tx, "SELECT revision FROM policy_versions WHERE group_id=$p0 ORDER BY revision DESC LIMIT 1", id);
            int revision = checked(Math.Max(groupRevisions.GetValueOrDefault(id), Convert.ToInt32(archived)) + 1);
            string networks = JsonSerializer.Serialize(g.AllowedNetworks);
            string banner = NormalizeWelcomeBanner(g.WelcomeBanner) ?? "";
            Run(db, tx, """
                INSERT INTO vpn_groups(id,name,address_pool,dns,routes,excluded_routes,allowed_networks,timeout_minutes,
                    full_tunnel,mtu,max_sessions,enabled,welcome_banner,allow_intra_group_access,revision)
                VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p4,$p6,$p7,$p8,1,$p9,$p10,$p11,$p12)
                """, id,g.Name,g.AddressPool,JsonSerializer.Serialize(g.Dns),networks,JsonSerializer.Serialize(g.ExcludedRoutes),
                g.SessionTimeoutMinutes,g.FullTunnel,g.Mtu,g.Enabled,banner,g.AllowIntraGroupAccess,revision);
            Run(db, tx, "INSERT INTO policy_versions VALUES($p0,$p1,$p2,$p3)", id,revision,
                JsonSerializer.Serialize(g with { Revision = revision, WelcomeBanner = banner }),Now());
        }
        var pools = data.Groups.ToDictionary(g => g.Id,g => g.AddressPool);
        foreach (var u in data.Users)
        {
            long id = Id(u.Id);
            var previous = previousUsers.GetValueOrDefault(id);
            Run(db, tx, """
                INSERT INTO users(id,username,role,enabled,password_hash,revision,vpn_auth_revision,allow_multi_login,email,
                    allow_intra_group_access,allow_cross_group_access,last_vpn_login_ip,last_vpn_login_utc)
                VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p5,$p6,$p7,$p8,$p9,$p10,$p11)
                """, id,u.Username,u.Role,u.Enabled,u.PasswordHash,generation,u.AllowMultiLogin,u.Email == null ? null : NormalizeEmail(u.Email),
                u.AllowIntraGroupAccess,u.AllowCrossGroupAccess,previous.Ip,previous.At);
            foreach (var group in u.GroupIds)
            {
                var groupId = Id(group);
                int? offset = null;
                if (u.StaticIpv4Offsets.TryGetValue(group,out var reservation))
                {
                    CheckStaticLease(db,tx,id,groupId,StaticIpAddress(pools[group],reservation));
                    offset = reservation;
                }
                Run(db,tx,"INSERT INTO memberships(user_id,group_id,static_ipv4_offset,static_ipv4_revision) VALUES($p0,$p1,$p2,$p3)",
                    id,groupId,offset,generation);
            }
        }
    }

    private void RestoreBackupServices(SqliteConnection db, SqliteTransaction tx, SettingsBackupData data,
        string[] missing)
    {
        var syslog = NormalizeSyslog(data.Syslog);
        Run(db, tx, """
            UPDATE syslog_settings SET enabled=$p0,protocol=$p1,host=$p2,port=$p3,ignore_ssl_errors=$p4,
                revision=revision+1,effective_ticks=$p5,destination=$p6 WHERE id=1
            """, syslog.Enabled,syslog.Protocol,syslog.Host,syslog.Port,syslog.IgnoreSslErrors,
            DateTimeOffset.UtcNow.UtcTicks,Destination(syslog));

        var email = NormalizeEmailSettings(data.Email, !string.IsNullOrEmpty(data.SmtpAuthorizationCode)) with
            { Revision = checked(ReadEmailSettings(db, tx).Revision + 1) };
        Run(db, tx, "UPDATE email_settings SET configuration=$p0,credential=$p1 WHERE id=1",
            JsonSerializer.Serialize(email), string.IsNullOrEmpty(data.SmtpAuthorizationCode) ? null : data.SmtpAuthorizationCode);
        // 已进入传输阶段的邮件保留真实投递结果。尚未发送的统一终止，避免在新配置下重放。
        int suppressed = Run(db, tx, """
            UPDATE email_messages SET status='suppressed',error='EMAIL_CONFIG_CHANGED'
            WHERE status IN ('pending','retry') OR (status='sending' AND transport=0)
            """);
        StageSuppressedMail(tx, suppressed, "EMAIL_BACKUP_RESTORED");
        Run(db, tx, """
            UPDATE email_messages SET error='EMAIL_BACKUP_RESTORED' WHERE status='sending' AND transport=1;
            DELETE FROM email_windows WHERE key NOT LIKE 'test:%';
            """);
        var downloads = data.ClientDownloads.Select(d => new StoredDownload(d.Os, d.Architecture, d.FileName, d.Url,
            d.Enabled && (d.FileId == null || !missing.Contains(d.FileName, StringComparer.Ordinal)), d.FileId)).ToArray();
        Run(db, tx, "UPDATE client_download_settings SET revision=revision+1,items_json=$p0 WHERE id=1", JsonSerializer.Serialize(downloads));
        Run(db, tx, "UPDATE session_audit_retention SET days=$p0,revision=revision+1 WHERE id=1", data.SessionRetentionDays);
    }
}
