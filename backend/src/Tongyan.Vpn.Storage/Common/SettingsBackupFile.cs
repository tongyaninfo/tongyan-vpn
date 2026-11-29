using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Storage.Common;

/// <summary>两个格式共用配置合同。SQLite 是新建的配置库，不复制业务库、WAL、证书索引或历史表。</summary>
public static class SettingsBackupFile
{
    public const int MaxBytes = 64 * 1024 * 1024;
    private const string Product = "Tongyan.Vpn.SettingsBackup";
    private const int ApplicationId = 0x5459424B;
    public const int FormatVersion = 1;
    private const string SettingsTable = """
        CREATE TABLE settings (format_version INTEGER NOT NULL, title TEXT NOT NULL, vpn_port INTEGER NOT NULL,
          client_host TEXT NOT NULL, syslog_json TEXT NOT NULL, email_json TEXT NOT NULL, smtp_authorization_code TEXT,
          session_retention_days INTEGER, schedule_json TEXT NOT NULL)
        """;
    private static readonly Dictionary<string, string> Tables = new()
    {
        ["settings"] = SettingsTable,
        ["users"] = "CREATE TABLE users (position INTEGER PRIMARY KEY, configuration TEXT NOT NULL)",
        ["vpn_groups"] = "CREATE TABLE vpn_groups (position INTEGER PRIMARY KEY, configuration TEXT NOT NULL)",
        ["client_downloads"] = "CREATE TABLE client_downloads (position INTEGER PRIMARY KEY, configuration TEXT NOT NULL)"
    };

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 32,
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict
    };
    private sealed record Document(string Product, SettingsBackupData Settings);

    public static void Write(string path, string format, SettingsBackupData data)
    {
        CheckFormat(format);
        if (data.Version != FormatVersion) throw InvalidFile();
        // API 使用独立、尚不存在的暂存路径，完整写完才发布给下载者。
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var stream = new FileStream(path, options))
        {
            if (format == "json")
            {
                JsonSerializer.Serialize(stream, new Document(Product, data), Json);
                CheckSize(stream.Length);
                stream.Flush(true);
                return;
            }
        }
        using var db = Connect(path, SqliteOpenMode.ReadWrite);
        using var tx = db.BeginTransaction();
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = $"PRAGMA application_id={ApplicationId}; PRAGMA user_version={FormatVersion};";
        cmd.ExecuteNonQuery();
        foreach (var ddl in Tables.Values)
        {
            cmd.CommandText = ddl;
            cmd.ExecuteNonQuery();
        }
        cmd.CommandText = "INSERT INTO settings VALUES($v,$t,$p,$h,$s,$e,$c,$r,$schedule)";
        cmd.Parameters.AddWithValue("$v", data.Version);
        cmd.Parameters.AddWithValue("$t", data.Title);
        cmd.Parameters.AddWithValue("$p", data.VpnPort);
        cmd.Parameters.AddWithValue("$h", data.ClientHost);
        cmd.Parameters.AddWithValue("$s", JsonSerializer.Serialize(data.Syslog, Json));
        cmd.Parameters.AddWithValue("$e", JsonSerializer.Serialize(data.Email, Json));
        cmd.Parameters.AddWithValue("$c", (object?)data.SmtpAuthorizationCode ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$r", (object?)data.SessionRetentionDays ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$schedule", JsonSerializer.Serialize(data.Schedule, Json));
        cmd.ExecuteNonQuery();
        WriteRows(cmd, "users", data.Users);
        WriteRows(cmd, "vpn_groups", data.Groups);
        WriteRows(cmd, "client_downloads", data.ClientDownloads);
        tx.Commit();
        CheckSize(new FileInfo(path).Length);
    }

    public static SettingsBackupData Read(string path, string format)
    {
        CheckFormat(format);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        CheckSize(stream.Length);
        try
        {
            if (format == "json")
            {
                var doc = JsonSerializer.Deserialize<Document>(stream, Json);
                return doc is { Product: Product, Settings.Version: FormatVersion } ? doc.Settings : throw InvalidFile();
            }

            // 文件头先排除业务 SQLite 文件和需要外部 WAL 的文件，随后只读校验本产品固定的表结构。
            Span<byte> header = stackalloc byte[100];
            if (stream.Length < header.Length) throw InvalidFile();
            stream.ReadExactly(header);
            if (!header[..16].SequenceEqual("SQLite format 3\0"u8) || header[18] != 1 || header[19] != 1 ||
                BinaryPrimitives.ReadInt32BigEndian(header[68..]) != ApplicationId ||
                BinaryPrimitives.ReadInt32BigEndian(header[60..]) != FormatVersion) throw InvalidFile();
            using var db = Connect(path, SqliteOpenMode.ReadOnly);
            // 解析外部备份时，SQLite 内部的单行分配也不能超过文件上限。
            SQLitePCL.raw.sqlite3_limit(db.Handle!, SQLitePCL.raw.SQLITE_LIMIT_LENGTH, MaxBytes);
            using var cmd = db.CreateCommand();
            cmd.CommandText = "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA cell_size_check=ON";
            cmd.ExecuteNonQuery();
            cmd.CommandText = "SELECT name,type,sql FROM sqlite_schema LIMIT 5";
            using (var rows = cmd.ExecuteReader())
            {
                var seen = new HashSet<string>();
                while (rows.Read())
                {
                    var name = rows.GetString(0);
                    if (rows.GetString(1) != "table" || !Tables.TryGetValue(name, out var expected) ||
                        rows.GetString(2) != expected || !seen.Add(name)) throw InvalidFile();
                }
                if (seen.Count != Tables.Count) throw InvalidFile();
            }
            cmd.CommandText = "PRAGMA quick_check(1)";
            if (!Equals(cmd.ExecuteScalar(), "ok")) throw InvalidFile();
            return ReadSettings(cmd);
        }
        catch (Exception ex) when (ex is JsonException or SqliteException or InvalidCastException or FormatException or OverflowException)
        {
            throw InvalidFile();
        }
    }

    private static SettingsBackupData ReadSettings(SqliteCommand cmd)
    {
        cmd.CommandText = "SELECT format_version,title,vpn_port,client_host,syslog_json,email_json,smtp_authorization_code,session_retention_days,schedule_json FROM settings LIMIT 2";
        SettingsBackupData settings;
        using (var r = cmd.ExecuteReader())
        {
            if (!r.Read() || r.GetInt64(0) != FormatVersion) throw InvalidFile();
            settings = new(FormatVersion, r.GetString(1), checked((int)r.GetInt64(2)), r.GetString(3),
                [], [], Parse<SyslogSettings>(r.GetString(4)), Parse<EmailSettings>(r.GetString(5)),
                r.IsDBNull(6) ? null : r.GetString(6), [], r.IsDBNull(7) ? null : checked((int)r.GetInt64(7)))
                { Schedule = Parse<SettingsBackupSchedule>(r.GetString(8)) };
            if (r.Read()) throw InvalidFile();
        }
        return settings with
        {
            Users = ReadRows<SettingsBackupUser>(cmd, "users"),
            Groups = ReadRows<GroupInfo>(cmd, "vpn_groups"),
            ClientDownloads = ReadRows<SettingsBackupDownload>(cmd, "client_downloads")
        };
    }

    private static void WriteRows<T>(SqliteCommand cmd, string table, T[] items)
    {
        cmd.Parameters.Clear();
        cmd.CommandText = $"INSERT INTO {table}(configuration) VALUES($data)";
        var value = cmd.Parameters.Add("$data", SqliteType.Text);
        cmd.Prepare();
        foreach (var item in items)
        {
            value.Value = JsonSerializer.Serialize(item, Json);
            cmd.ExecuteNonQuery();
        }
    }

    private static T[] ReadRows<T>(SqliteCommand cmd, string table)
    {
        // 表名只由本类的固定调用点传入。
        cmd.CommandText = $"SELECT configuration FROM {table} ORDER BY position";
        using var r = cmd.ExecuteReader();
        var result = new List<T>();
        while (r.Read()) result.Add(Parse<T>(r.GetString(0)));
        return result.ToArray();
    }

    private static T Parse<T>(string value) => JsonSerializer.Deserialize<T>(value, Json) ?? throw InvalidFile();

    private static SqliteConnection Connect(string path, SqliteOpenMode mode)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = mode, Cache = SqliteCacheMode.Private, Pooling = false
        }.ToString());
        try { db.Open(); return db; }
        catch { db.Dispose(); throw; }
    }

    private static void CheckSize(long length)
    {
        if (length > MaxBytes) throw new StoreFault(413, "BACKUP_TOO_LARGE", "备份文件超过 64 MiB。");
    }
    private static void CheckFormat(string format)
    {
        if (format is not ("json" or "sqlite")) throw StoreFault.Invalid("请选择 JSON 或 SQLite 备份格式。");
    }
    private static StoreFault InvalidFile() => StoreFault.Invalid("配置备份的内容、文件格式或版本无效。");
}
