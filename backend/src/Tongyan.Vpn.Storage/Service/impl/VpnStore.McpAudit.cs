using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Data;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private string McpAuditPath => Path.Combine(DataDirectory, "vpn-mcp-audit.sqlite3");
    private string McpAuditKeyPath => Path.Combine(DataDirectory, "mcp-audit.wrap");
    private const long McpAuditReserveBytes = 128L * 1024 * 1024;
    private sealed record McpRequestData(string Url, string Headers, string Body, string? PeerIp);
    private sealed record McpResponseData(string Headers, string Body);
    private const string CallColumns = "id,instance_id,instance_name,key_id,key_name,started_utc,finished_utc,source_ip,http_method,method,tool,status,success,duration_ms";

    private static McpCall ReadCall(SqliteDataReader r) => new(Key(r, 0), r.GetString(1), r.GetString(2), OptionalText(r, 3),
        OptionalText(r, 4), r.GetString(5), OptionalText(r, 6), r.GetString(7), r.GetString(8), OptionalText(r, 9), OptionalText(r, 10),
        r.IsDBNull(11) ? null : r.GetInt32(11), r.IsDBNull(12) ? null : r.GetBoolean(12), r.IsDBNull(13) ? null : r.GetInt64(13));

    // 首次创建和写入密钥指纹受独立库写锁保护，丢失或替换保护文件时绝不覆盖现有记录。
    private SqliteConnection OpenMcpAudit()
    {
        EnsurePrivateDatabaseFile(McpAuditPath);
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = McpAuditPath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
            ForeignKeys = true,
            DefaultTimeout = 5
        }.ToString());
        try
        {
            db.Open();
            var version = OutboxVersion(db, null);
            if (version == (0, 0))
            {
                using var tx = db.BeginTransaction(deferred: false);
                version = OutboxVersion(db, tx);
                if (version == (0, 0) && Equals(One(db, tx, "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"), 0L))
                {
                    if (!File.Exists(McpAuditKeyPath))
                    {
                        byte[] newKey = RandomNumberGenerator.GetBytes(32);
                        try { WritePrivateFile(McpAuditKeyPath, newKey); }
                        finally { CryptographicOperations.ZeroMemory(newKey); }
                    }
                    var key = LoadMcpAuditKey();
                    try
                    {
                        Run(db, tx, Schema.McpAuditV1);
                        Run(db, tx, "CREATE TABLE audit_key(digest BLOB NOT NULL); INSERT INTO audit_key VALUES($p0)", SHA256.HashData(key));
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                    Run(db, tx, $"PRAGMA application_id={Schema.McpAuditApplicationId}; PRAGMA user_version=1");
                    version = (Schema.McpAuditApplicationId, 1);
                }
                tx.Commit();
            }
            if (version != (Schema.McpAuditApplicationId, 1)) throw new InvalidDataException("MCP 审计数据库版本或所属应用无效。");
            if (!Equals(One(db, null, "PRAGMA journal_mode"), "wal") && !Equals(One(db, null, "PRAGMA journal_mode=WAL"), "wal"))
                throw new IOException("MCP 审计库无法启用 WAL。");
            return db;
        }
        catch { db.Dispose(); throw; }
    }

    private byte[] LoadMcpAuditKey()
    {
        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(McpAuditKeyPath) &
            (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite)) != 0)
            throw new UnauthorizedAccessException("MCP 审计保护文件权限无效。");
        var key = File.ReadAllBytes(McpAuditKeyPath);
        if (key.Length == 32) return key;
        CryptographicOperations.ZeroMemory(key);
        throw new InvalidDataException("MCP 审计保护文件无效。");
    }

    private AesGcm CreateMcpCipher(SqliteConnection db)
    {
        var key = LoadMcpAuditKey();
        try
        {
            var expected = One(db, null, "SELECT digest FROM audit_key") as byte[];
            if (expected == null || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(key), expected))
                throw new InvalidDataException("MCP 审计保护文件与数据库不匹配。");
            return new AesGcm(key, 16);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static byte[] SealMcp<T>(AesGcm aes, string aad, T value)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(value);
        try
        {
            byte[] sealedData = new byte[28 + plain.Length];
            var nonce = sealedData.AsSpan(0, 12);
            RandomNumberGenerator.Fill(nonce);
            aes.Encrypt(nonce, plain, sealedData.AsSpan(28), sealedData.AsSpan(12, 16), Encoding.UTF8.GetBytes(aad));
            return sealedData;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static T OpenMcpBody<T>(AesGcm aes, string aad, byte[] sealedData)
    {
        if (sealedData.Length < 28) throw new InvalidDataException("MCP 审计密文无效。");
        byte[] plain = new byte[sealedData.Length - 28];
        try
        {
            aes.Decrypt(sealedData.AsSpan(0, 12), sealedData.AsSpan(28), sealedData.AsSpan(12, 16), plain, Encoding.UTF8.GetBytes(aad));
            return JsonSerializer.Deserialize<T>(plain) ?? throw new InvalidDataException("MCP 审计原文无效。");
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    // 给同卷 VPN 主库和已受理调用的收尾预留空间，阈值只拦截新审计的接收。
    public void EnsureMcpAuditCapacity()
    {
        if (new DriveInfo(DataDirectory).AvailableFreeSpace < McpAuditReserveBytes)
            throw new IOException("MCP 审计存储空间不足。");
    }

    public string BeginMcpCall(McpCallStart start)
    {
        EnsureMcpAuditCapacity();
        using var db = OpenMcpAudit(); using var aes = CreateMcpCipher(db);
        long id = ids.NewId();
        string callId = id.ToString(CultureInfo.InvariantCulture);
        var body = SealMcp(aes, callId + ":request", new McpRequestData(start.Url, start.RequestHeaders, start.RequestBody, start.PeerIp));
        Run(db, null, """
            INSERT INTO calls(id,instance_id,instance_name,started_utc,source_ip,http_method,request)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6)
            """, id, start.InstanceId, start.InstanceName, Now(), start.SourceIp, start.HttpMethod, body);
        return callId;
    }

    public void IdentifyMcpCall(string id, string? keyId, string? keyName, string? method, string? tool)
    {
        using var db = OpenMcpAudit();
        Run(db, null, "UPDATE calls SET key_id=$p0,key_name=$p1,method=$p2,tool=$p3 WHERE id=$p4 AND finished_utc IS NULL",
            keyId, keyName, method, tool, Id(id));
    }

    public void ReserveMcpOperation(string keyId, string operationId, string tool, string callId)
    {
        if (!Guid.TryParse(operationId, out var parsed) || parsed == Guid.Empty)
            throw StoreFault.Invalid("写操作需要有效的 operationId（UUID）。");
        var op = mcpOperation.Value;
        if (op is not { Disposed: false, Writes: true } || op.KeyId != keyId || op.Tool != tool || op.CallId != callId)
            throw McpDenied();
        using var db = OpenMcpAudit(); using var tx = db.BeginTransaction(deferred: false);
        string normalized = parsed.ToString("N");
        // 先领取写操作号再产生业务副作用，中断也保留原受理号，供管理员核对实际状态。
        if (One(db, tx, "SELECT call_id FROM write_receipts WHERE key_id=$p0 AND operation_id=$p1", keyId, normalized) is long previous)
            throw new StoreFault(409, "MCP_OPERATION_REPLAY", $"此操作号已受理，请核对原调用 {previous} 的结果。");
        Run(db, tx, "INSERT INTO write_receipts VALUES($p0,$p1,$p2,$p3)", keyId, normalized, tool, Id(callId));
        tx.Commit();
    }

    public void FinishMcpCall(string id, string? keyId, string? keyName, string? method, string? tool, int status, bool success,
        string responseHeaders, string responseBody)
    {
        using var db = OpenMcpAudit(); using var aes = CreateMcpCipher(db);
        var body = SealMcp(aes, id + ":response", new McpResponseData(responseHeaders, responseBody));
        string end = Now();
        CheckRevision(Run(db, null, """
            UPDATE calls SET key_id=coalesce($p0,key_id),key_name=coalesce($p1,key_name),method=coalesce($p2,method),
                tool=coalesce($p3,tool),status=$p4,success=$p5,finished_utc=$p6,
                duration_ms=max(0,round((julianday($p6)-julianday(started_utc))*86400000)),response=$p7
            WHERE id=$p8 AND finished_utc IS NULL
            """, keyId, keyName, method, tool, status, success, end, body, Id(id)));
    }

    public Page<McpCall> ListMcpCalls(int page = 1, int pageSize = 50, string? keyId = null, string? tool = null, string? sourceIp = null,
        bool? success = null, DateTimeOffset? from = null, DateTimeOffset? to = null)
    {
        var slice = Slice(page, pageSize);
        if (from > to || tool?.Length > 160 || sourceIp?.Length > 128) throw StoreFault.Invalid("审计筛选参数无效。");
        if (keyId != null) _ = Id(keyId);
        if (!File.Exists(McpAuditPath)) return new([], 0, page, pageSize);
        List<string> predicates = [];
        List<object?> args = [];
        void Filter(string comparison, object? value)
        {
            if (value == null) return;
            predicates.Add(comparison + "$p" + args.Count.ToString(CultureInfo.InvariantCulture));
            args.Add(value);
        }
        Filter("key_id=", keyId);
        if (tool != null)
        {
            string parameter = "$p" + args.Count.ToString(CultureInfo.InvariantCulture);
            predicates.Add($"(tool={parameter} OR method={parameter})");
            args.Add(tool);
        }
        Filter("source_ip=", sourceIp); Filter("success=", success);
        Filter("started_utc>=", from?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        Filter("started_utc<=", to?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        string where = predicates.Count == 0 ? "" : " WHERE " + string.Join(" AND ", predicates);
        using var db = OpenMcpAudit(); using var tx = db.BeginTransaction(deferred: true);
        long count = (long)One(db, tx, "SELECT COUNT(*) FROM calls" + where, args.ToArray())!;
        string pagination = $" ORDER BY started_utc DESC,id DESC LIMIT $p{args.Count} OFFSET $p{args.Count + 1}";
        return new(Rows(db, tx, "SELECT " + CallColumns + " FROM calls" + where + pagination, ReadCall, [.. args, slice.Limit, slice.Offset]), count, page, pageSize);
    }

    public McpCallDetail ReadMcpCall(string id, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        long callId = Id(id);
        string canonical = callId.ToString(CultureInfo.InvariantCulture);
        // 原文含可复用鉴权头。必须有有效的管理会话且成功记录访问审计，MCP 工具本身不能使用此入口。
        RecordAudit(actor, "mcp.call.inspect", id, cookie);
        if (!File.Exists(McpAuditPath)) throw StoreFault.Missing();
        using var db = OpenMcpAudit(); using var aes = CreateMcpCipher(db);
        var detail = Rows(db, null, "SELECT " + CallColumns + ",request,response FROM calls WHERE id=$p0", r =>
        {
            var request = OpenMcpBody<McpRequestData>(aes, canonical + ":request", (byte[])r[14]);
            var response = r.IsDBNull(15) ? null : OpenMcpBody<McpResponseData>(aes, canonical + ":response", (byte[])r[15]);
            return new McpCallDetail(ReadCall(r), request.Url, request.Headers, request.Body, response?.Headers, response?.Body, request.PeerIp);
        }, callId);
        var result = detail.SingleOrDefault() ?? throw StoreFault.Missing();
        using var main = Open();
        return result with
        {
            BusinessAuditIds = [.. Rows(main,null,
            "SELECT audit_id FROM mcp_business_audits WHERE call_id=$p0 ORDER BY audit_id",r=>Key(r,0),canonical)]
        };
    }

    public int PruneMcpCalls(DateTimeOffset now)
    {
        if (!File.Exists(McpAuditPath)) return 0;
        // 唯一管理进程内串行化留存调整与单批清理；审计库慢或不可写时不占用 VPN 主库写锁。
        lock (mcpRetentionGate)
        {
            int days = GetMcpSettings().RetentionDays;
            using var db = OpenMcpAudit();
            return Run(db, null, """
                DELETE FROM calls WHERE id IN (SELECT id FROM calls WHERE started_utc<$p0 ORDER BY started_utc,id LIMIT 512)
                """, now.AddDays(-days).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        }
    }
}
