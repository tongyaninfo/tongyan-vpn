using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    public SettingsBackupData ExportSettingsBackup(string actor, string cookie, string format)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        return ExportSettingsBackupCore(actor, cookie, format);
    }

    public SettingsBackupData ExportScheduledSettingsBackup(string format) =>
        ExportSettingsBackupCore("system", null, format);

    private SettingsBackupData ExportSettingsBackupCore(string actor, string? cookie, string format)
    {
        CheckBackupFormat(format);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        if (cookie != null) RequireAdmin(db, tx, actor, cookie, "vpn_backup_create","vpn_backup_restore");
        // 配置与审计处于同一快照。只选择业务字段，尤其避免从证书派生出本地安装包的下载地址。
        var server = Rows(db, tx, "SELECT title,vpn_port,client_host FROM settings WHERE id=1",
            r => (Title: r.GetString(0), Port: r.GetInt32(1), Host: r.GetString(2))).SingleOrDefault();
        if (server.Title == null) throw StoreFault.Conflict("请先完成系统初始化。");
        var users = Rows(db, tx, """
            SELECT u.id,u.username,u.role,u.enabled,u.password_hash,u.email,u.allow_multi_login,
                u.allow_intra_group_access,u.allow_cross_group_access,
                (SELECT json_group_array(CAST(m.group_id AS TEXT) ORDER BY m.group_id) FROM memberships m WHERE m.user_id=u.id),
                u.revision,
                (SELECT json_group_object(CAST(m.group_id AS TEXT),m.static_ipv4_offset ORDER BY m.group_id)
                 FROM memberships m WHERE m.user_id=u.id AND m.static_ipv4_offset IS NOT NULL)
            FROM users u ORDER BY u.id
            """, r => new SettingsBackupUser(Key(r,0),r.GetString(1),r.GetString(2),r.GetBoolean(3),r.GetString(4),
                r.IsDBNull(5) ? null : r.GetString(5),r.GetBoolean(6),r.GetBoolean(7),r.GetBoolean(8),Strings(r,9),r.GetInt32(10))
                { StaticIpv4Offsets = JsonSerializer.Deserialize<Dictionary<string,int>>(r.GetString(11))! });
        var groups = Rows(db, tx, $"SELECT {GroupColumns} FROM vpn_groups g ORDER BY g.id", ReadGroup);
        var email = ReadEmailSettings(db, tx);
        var smtpCode = email.HasAuthorizationCode ? ReadSmtpCredential(db, tx, email) : null;
        var downloads = JsonSerializer.Deserialize<SettingsBackupDownload[]>((string)One(db, tx,
            "SELECT items_json FROM client_download_settings WHERE id=1")!)!;
        var syslog = Rows(db, tx, $"SELECT {SyslogColumns} FROM syslog_settings WHERE id=1", ReadSyslogSettings).Single();
        object? days = One(db, tx, "SELECT days FROM session_audit_retention WHERE id=1");
        var data = new SettingsBackupData(1,server.Title,server.Port,server.Host,users.ToArray(),groups.ToArray(),
            syslog,email,smtpCode,downloads,days is long number ? checked((int)number) : null);
        Audit(db, tx, actor, "settings.backup.export", $"format={format} users={users.Count} groups={groups.Count}");
        CommitWithActivities(tx);
        return data;
    }

    public SettingsBackupPreview PreviewSettingsBackup(SettingsBackupData data, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        RequireAdmin(db, tx, actor, cookie, "vpn_backup_preview","vpn_backup_import","vpn_backup_restore");
        ValidateSettingsBackup(data);
        var missing = MissingBackupDownloads(data);
        return new(BackupState(db, tx, missing), missing);
    }

    public bool WasSettingsBackupRestored(string operationId)
    {
        if (!Guid.TryParse(operationId, out var id)) return false;
        using var db = Open();
        return HasBackupReceipt(db, null, id);
    }

    private static bool HasBackupReceipt(SqliteConnection db, SqliteTransaction? tx, Guid operationId) =>
        One(db, tx, "SELECT 1 FROM audit WHERE action='settings.backup.restore' AND target=$p0 LIMIT 1",
            $"operationId={operationId:N}") != null;

    private static void CheckBackupFormat(string format)
    {
        if (format is not ("json" or "sqlite")) throw StoreFault.Invalid("配置备份格式无效。");
    }

    private string[] MissingBackupDownloads(SettingsBackupData data) => data.ClientDownloads
        .Where(d => d.FileId is { } id && !File.Exists(DownloadPath(id))).Select(d => d.FileName)
        .Order(StringComparer.Ordinal).ToArray();

    private static string BackupState(SqliteConnection db, SqliteTransaction tx, string[] missingDownloads)
    {
        // 配置修订、增删对象和本地包可用性共同保护预览；流量、登录时间等运行状态不影响导入。
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var command = Cmd(db, tx, """
            SELECT kind,id,rev FROM (
                SELECT 1 AS kind,id,revision AS rev FROM settings UNION ALL
                SELECT 2,id,revision FROM users UNION ALL SELECT 3,id,revision FROM vpn_groups UNION ALL
                SELECT 4,id,revision FROM syslog_settings UNION ALL
                SELECT 5,id,revision FROM client_download_settings UNION ALL
                SELECT 6,id,revision FROM session_audit_retention
            ) ORDER BY kind,id
            """);
        using (var reader = command.ExecuteReader())
            while (reader.Read())
                hash.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant(
                    $"{reader.GetInt32(0)}:{reader.GetInt64(1)}:{reader.GetInt32(2)}\n")));
        // 静态地址修改不改变账号权限或组策略修订，必须单独纳入恢复预览校验。
        using var bindings = Cmd(db,tx,"""
            SELECT group_id,user_id,static_ipv4_offset,static_ipv4_revision FROM memberships
            WHERE static_ipv4_offset IS NOT NULL ORDER BY group_id,user_id
            """);
        using (var reader = bindings.ExecuteReader())
            while (reader.Read())
                hash.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant(
                    $"ip:{reader.GetInt64(0)}:{reader.GetInt64(1)}:{reader.GetInt32(2)}:{reader.GetInt32(3)}\n")));
        hash.AppendData(Encoding.ASCII.GetBytes(ReadEmailSettings(db, tx).Revision.ToString(CultureInfo.InvariantCulture)));
        hash.AppendData(JsonSerializer.SerializeToUtf8Bytes(missingDownloads));
        return Convert.ToHexString(hash.GetHashAndReset());
    }
}
