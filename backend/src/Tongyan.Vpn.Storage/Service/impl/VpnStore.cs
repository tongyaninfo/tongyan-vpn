using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Data;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private readonly string connectionString;
    private readonly YiteIdService ids;
    public string DataDirectory { get; }
    public VpnStore(string dataDirectory, ushort workerId = 1)
    {
        DataDirectory = Path.GetFullPath(dataDirectory);
        CreatePrivateDirectory(DataDirectory);
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(DataDirectory, "vpn.sqlite3"),
            ForeignKeys = true,
            Pooling = false,
            DefaultTimeout = 5
        }.ToString();
        ids = new YiteIdService(workerId);
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(path);
        else
        {
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            if ((File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                throw new InvalidOperationException("数据目录允许非所有者写入，请配置服务专用目录。");
        }
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        connection.Open();
        return connection;
    }

    private static SqliteCommand Cmd(SqliteConnection db, SqliteTransaction? tx, string sql, params object?[] values)
    {
        var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = sql;
        for (int i = 0; i < values.Length; i++)
            command.Parameters.AddWithValue($"$p{i}", values[i] ?? DBNull.Value);
        return command;
    }

    private static int Run(SqliteConnection db, SqliteTransaction? tx, string sql, params object?[] values)
    {
        using var command = Cmd(db, tx, sql, values);
        return command.ExecuteNonQuery();
    }
    private static object? One(SqliteConnection db, SqliteTransaction? tx, string sql, params object?[] values)
    {
        using var command = Cmd(db, tx, sql, values);
        return command.ExecuteScalar();
    }
    private static List<T> Rows<T>(SqliteConnection db, SqliteTransaction? tx, string sql, Func<SqliteDataReader, T> map, params object?[] values)
    {
        using var command = Cmd(db, tx, sql, values);
        using var reader = command.ExecuteReader();
        var result = new List<T>();
        while (reader.Read()) result.Add(map(reader));
        return result;
    }

    public void Migrate()
    {
        try { MigrateCore(); }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            // 配置可能尚不可读；启动期故障保留在本机日志，不输出连接串、文件名或异常正文。
            Console.Error.WriteLine("vpn-storage storage.migration.failed severity=2");
            PublishStartupActivity(new("vpn-storage", "storage.migration.failed", 2));
            throw;
        }
    }

    private static void EnsurePrivateDatabaseFile(string path)
    {
        if (!File.Exists(path))
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.ReadWrite };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            try { using var file = new FileStream(path, options); }
            catch (IOException) when (File.Exists(path)) { /* 另一个进程刚创建同一文件。 */ }
        }
    }

    private void MigrateCore()
    {
        // 主库迁移只涉及业务库；出站库不可写时不影响 VPN 启动和认证。
        EnsurePrivateDatabaseFile(Path.Combine(DataDirectory, "vpn.sqlite3"));
        using var db = Open();
        long previousVersion;
        // BEGIN IMMEDIATE 跨进程串行化建表，不允许接管其他程序的库或降级运行。
        using (var tx = db.BeginTransaction(deferred: false))
        {
            long version = (long)One(db, tx, "PRAGMA user_version")!;
            previousVersion = version;
            long application = (long)One(db, tx, "PRAGMA application_id")!;
            if (version == 0 && application == 0 && (long)One(db, tx, "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")! == 0)
            {
                Run(db, tx, Schema.Initial);
                Run(db, tx, "INSERT INTO migration_history VALUES(1,$p0)", Now());
                Run(db, tx, $"PRAGMA application_id={Schema.ApplicationId}; PRAGMA user_version=1");
            }
            else if (application != Schema.ApplicationId || version is < 1 or > Schema.CurrentVersion)
                throw new InvalidOperationException("数据文件版本或所属应用不匹配，已停止启动。");
            else if (version < Schema.CurrentVersion)
                BackupBeforeMigration(version);
            if (version < 2)
            {
                Run(db, tx, Schema.SyslogV2);
                Run(db, tx, "INSERT INTO migration_history VALUES(2,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=2");
            }
            if (version < 3)
            {
                Run(db, tx, Schema.WelcomeBannerV3);
                Run(db, tx, "INSERT INTO migration_history VALUES(3,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=3");
            }
            if (version < 4)
            {
                Run(db, tx, Schema.TrafficV4);
                Run(db, tx, "INSERT INTO migration_history VALUES(4,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=4");
            }
            if (version < 5)
            {
                Run(db, tx, Schema.SessionAuditV5);
                Run(db, tx, "INSERT INTO migration_history VALUES(5,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=5");
            }
            if (version < 6)
            {
                Run(db, tx, Schema.GroupSessionsV6);
                Run(db, tx, "INSERT INTO migration_history VALUES(6,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=6");
            }
            if (version < 7)
            {
                Run(db, tx, Schema.UserMultiLoginV7);
                Run(db, tx, "INSERT INTO migration_history VALUES(7,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=7");
            }
            if (version < 8)
            {
                Run(db, tx, Schema.EmailV8);
                Run(db, tx, "INSERT INTO migration_history VALUES(8,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=8");
            }
            if (version < 9)
            {
                Run(db, tx, Schema.ClientDownloadsV9);
                var downloads = ClientDownloadDefaults.Create();
                Run(db, tx, "INSERT INTO client_download_settings(id,revision,items_json) VALUES(1,$p0,$p1)",
                    downloads.Revision, JsonSerializer.Serialize(downloads.Items));
                Run(db, tx, "INSERT INTO migration_history VALUES(9,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=9");
            }
            if (version < 10)
            {
                Run(db, tx, Schema.PeerAccessV10);
                Run(db, tx, "INSERT INTO migration_history VALUES(10,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=10");
            }
            if (version < 11)
            {
                Run(db, tx, Schema.StaticIpv4V11);
                Run(db, tx, "INSERT INTO migration_history VALUES(11,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=11");
            }
            if (version < 12)
            {
                Run(db, tx, Schema.McpV12);
                Run(db, tx, "INSERT INTO mcp_settings VALUES(1,$p0,0,30,1)", Guid.NewGuid().ToString("N"));
                Run(db, tx, "INSERT INTO migration_history VALUES(12,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=12");
            }
            if (version < 13)
            {
                Run(db, tx, Schema.IPLocationV13);
                Run(db, tx, "INSERT INTO migration_history VALUES(13,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=13");
            }
            if (version < 14)
            {
                Run(db, tx, Schema.SecurityV14);
                Run(db, tx, "INSERT INTO migration_history VALUES(14,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=14");
            }
            if (version < 15)
            {
                Run(db, tx, Schema.PasswordPolicyV15);
                Run(db, tx, "INSERT INTO migration_history VALUES(15,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=15");
            }
            if (version < 16)
            {
                Run(db, tx, Schema.PasswordPolicyV16);
                Run(db, tx, "INSERT INTO migration_history VALUES(16,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=16");
            }
            if (version < 17)
            {
                Run(db, tx, Schema.SecurityLoginV17);
                Run(db, tx, "INSERT INTO migration_history VALUES(17,$p0)", Now());
                Run(db, tx, "PRAGMA user_version=17");
            }
            MigrateLegacySmtpCredential(db, tx);
            tx.Commit();
        }
        if (!Equals(One(db, null, "PRAGMA journal_mode=WAL"), "wal"))
            throw new InvalidOperationException("SQLite 无法启用 WAL，已停止启动。");
        if (previousVersion < Schema.CurrentVersion)
        {
            string code = previousVersion == 0 ? "storage.created" : "storage.migrated";
            Console.WriteLine($"vpn-storage {code} severity=5 version={Schema.CurrentVersion}");
            // 新建库尚无启用的目标；仅将已有配置的升级交给后台按发生时的配置检查。
            if (previousVersion > 0)
                PublishStartupActivity(new("vpn-storage", code, 5, new Dictionary<string, string>
                { ["revision"] = Schema.CurrentVersion.ToString(CultureInfo.InvariantCulture) }));
        }
    }

    private void BackupBeforeMigration(long sourceVersion)
    {
        // 外层 BEGIN IMMEDIATE 阻止两个进程同时迁移；独立只读快照也包含已提交的 WAL 页面。
        string path = Path.Combine(DataDirectory, $"vpn-pre-v{sourceVersion + 1}-{DateTime.UtcNow:yyyyMMddTHHmmssZ}-{Guid.NewGuid():N}.sqlite3");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (new FileStream(path, options)) { }
        using var source = Open();
        using var backup = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        backup.Open();
        source.BackupDatabase(backup);
        if (!Equals(One(backup, null, "PRAGMA quick_check"), "ok") ||
            !Equals(One(backup, null, "PRAGMA user_version"), sourceVersion))
            throw new InvalidOperationException("迁移备份未通过校验，已停止升级。");
    }

    private static string Now() => DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
    private static string Key(SqliteDataReader row, int index) => row.GetInt64(index).ToString(CultureInfo.InvariantCulture);
    private static long Id(string text) =>
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id > 0 ? id : throw StoreFault.Invalid("标识符无效。");
    private long Audit(SqliteConnection db, SqliteTransaction tx, string actor, string action, string target,
        IReadOnlyDictionary<string,string>? fields = null)
    {
        long id = ids.NewId();
        Run(db, tx, "INSERT INTO audit VALUES($p0,$p1,$p2,$p3,$p4)", id, Now(), actor, action, target);
        if (mcpOperation.Value is { } op && op.Actor == actor && op.CallId != null)
            Run(db,tx,"INSERT INTO mcp_business_audits VALUES($p0,$p1)",id,op.CallId);
        StageAudit(tx, id, actor, action, fields);
        return id;
    }

    public void RecordAudit(string actor, string action, string target, string? sessionCookie = null,
        IReadOnlyDictionary<string,string>? fields = null)
    {
        using var db = Open(); using var tx = db.BeginTransaction();
        if (sessionCookie != null) RequireAdmin(db, tx, actor, sessionCookie, McpAuditTools(action));
        else if (mcpOperation.Value is { } op && (op.Actor != actor || op.Disposed ||
            !(op.Tool is "vpn_listener_apply" or "vpn_backup_restore" && action is "vpn.listener.applied" or "vpn.listener.failed" or "vpn.listener.unconfirmed" ||
              op.Tool == "vpn_session_disconnect" && action is "session.disconnect.confirmed" or "session.disconnect.failed" or "session.disconnect.unconfirmed" ||
              op.Tool == "vpn_syslog_test" && action == "syslog.test.result")))
            throw McpDenied();
        Audit(db, tx, actor, action, target, fields);
        CommitWithActivities(tx);
    }

    private static void CheckRevision(int changed)
    {
        if (changed == 0) throw StoreFault.Conflict("记录已变更或不存在，请刷新后重试。");
    }
    private static (int Limit, long Offset) Slice(int page, int pageSize)
    {
        if (page is < 1 or > 1000000 || pageSize is < 1 or > 100) throw StoreFault.Invalid("分页参数无效。");
        return (pageSize, (long)(page - 1) * pageSize);
    }
}
