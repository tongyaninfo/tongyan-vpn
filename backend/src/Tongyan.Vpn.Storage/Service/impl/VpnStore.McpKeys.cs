using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    private readonly object mcpRetentionGate = new();
    private const string McpKeyColumns = """
        k.id,k.name,k.mode,(SELECT json_group_array(tool ORDER BY tool) FROM mcp_grants WHERE key_id=k.id),
        k.created_utc,k.created_by,k.expires_utc,k.revoked_utc,k.revision,k.prefix,k.last_used_utc
        """;
    private static string? OptionalText(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    private static McpKey ReadKey(SqliteDataReader r) => new(Key(r, 0), r.GetString(1), r.GetString(2), Strings(r, 3),
        r.GetString(4), r.GetString(5), OptionalText(r, 6), OptionalText(r, 7), r.GetInt32(8), r.GetString(9), OptionalText(r, 10));

    private static McpSettings ReadMcpSettings(SqliteConnection db, SqliteTransaction? tx) =>
        Rows(db, tx, """
            SELECT m.instance_id,coalesce(s.title,''),m.enabled,m.retention_days,m.revision
            FROM mcp_settings m LEFT JOIN settings s ON s.id=m.id WHERE m.id=1
            """, r => new McpSettings(r.GetString(0), r.GetString(1), r.GetBoolean(2), r.GetInt32(3), r.GetInt32(4))).Single();

    public McpSettings GetMcpSettings()
    {
        using var db = Open();
        return ReadMcpSettings(db, null);
    }

    public McpSettings UpdateMcpSettings(bool enabled, int retentionDays, int revision, string actor, string cookie)
    {
        if (retentionDays is < 1 or > 3650) throw StoreFault.Invalid("MCP 审计留存须在 1 至 3650 天之间。");
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        lock (mcpRetentionGate) return SaveMcpSettings(enabled, retentionDays, revision, actor, cookie);
    }

    private McpSettings SaveMcpSettings(bool enabled, int retentionDays, int revision, string actor, string cookie)
    {
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        CheckRevision(Run(db, tx, "UPDATE mcp_settings SET enabled=$p0,retention_days=$p1,revision=revision+1 WHERE id=1 AND revision=$p2",
            enabled, retentionDays, revision));
        Audit(db, tx, actor, "mcp.settings.update", $"enabled={enabled} retentionDays={retentionDays}");
        var result = ReadMcpSettings(db, tx);
        CommitWithActivities(tx);
        return result;
    }

    public Page<McpKey> ListMcpKeys(int page = 1, int pageSize = 50) =>
        List("mcp_keys k", McpKeyColumns, "k.id DESC", ReadKey, page, pageSize);

    public McpKey GetMcpKey(string id)
    {
        using var db = Open();
        return FindMcpKey(db, null, Id(id));
    }

    public McpIssuedKey CreateMcpKey(McpNewKey input, IReadOnlyDictionary<string, bool> catalog, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        string name = input.Name?.Trim() ?? "";
        if (name.Length is < 1 or > 100 || name.Any(char.IsControl)) throw StoreFault.Invalid("Key 名称须为 1 至 100 个可显示字符。");
        if (input.Mode is not ("read" or "readwrite")) throw StoreFault.Invalid("Key 授权模式无效。");
        if (input.ExpiresUtc <= DateTimeOffset.UtcNow) throw StoreFault.Invalid("Key 到期时间必须在未来。");
        if (input.Scopes is not { Length: > 0 and <= 512 } || input.Scopes.Distinct(StringComparer.Ordinal).Count() != input.Scopes.Length ||
            input.Scopes.Any(tool => string.IsNullOrEmpty(tool) || !catalog.TryGetValue(tool, out var writes) || (writes && input.Mode != "readwrite")))
            throw StoreFault.Invalid("请为 Key 选择有效且符合模式的具体工具。");
        var selected = input.Scopes.ToHashSet(StringComparer.Ordinal);
        foreach (string scope in input.Scopes)
            if (RequiredMcpBase(scope) is { } required && !selected.Contains(required))
                throw StoreFault.Invalid($"邮件通知工具 {scope} 还需勾选对应业务权限 {required}。");
        string secret = "tvpn_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        long id = ids.NewId();
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        Run(db, tx, """
            INSERT INTO mcp_keys(id,name,prefix,digest,mode,created_utc,created_by,expires_utc,revision)
            VALUES($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,1)
            """, id, name, secret[..13], CredentialHash.Digest(secret), input.Mode, Now(), actor, input.ExpiresUtc?.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff+00:00", CultureInfo.InvariantCulture));
        foreach (var scope in input.Scopes)
            Run(db, tx, "INSERT INTO mcp_grants VALUES($p0,$p1,$p2)", id, scope, catalog[scope]);
        Audit(db, tx, actor, "mcp.key.create", id.ToString(CultureInfo.InvariantCulture));
        var key = FindMcpKey(db, tx, id);
        CommitWithActivities(tx);
        return new(key, secret);
    }

    private static McpKey FindMcpKey(SqliteConnection db, SqliteTransaction? tx, long id) =>
        Rows(db, tx, $"SELECT {McpKeyColumns} FROM mcp_keys k WHERE k.id=$p0", ReadKey, id).SingleOrDefault() ?? throw StoreFault.Missing();

    public McpKey RevokeMcpKey(string id, int revision, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        long keyId = Id(id);
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        CheckRevision(Run(db, tx, "UPDATE mcp_keys SET revoked_utc=$p0,revision=revision+1 WHERE id=$p1 AND revision=$p2 AND revoked_utc IS NULL", Now(), keyId, revision));
        Audit(db, tx, actor, "mcp.key.revoke", id);
        var key = FindMcpKey(db, tx, keyId);
        CommitWithActivities(tx);
        return key;
    }

    public void DeleteMcpKey(string id, int revision, string actor, string cookie)
    {
        ArgumentException.ThrowIfNullOrEmpty(cookie);
        using var db = Open(); using var tx = db.BeginTransaction(deferred: false);
        RequireAdmin(db, tx, actor, cookie);
        CheckRevision(Run(db, tx, "DELETE FROM mcp_keys WHERE id=$p0 AND revision=$p1 AND revoked_utc IS NOT NULL", Id(id), revision));
        Audit(db, tx, actor, "mcp.key.delete", id);
        CommitWithActivities(tx);
    }

    private static StoreFault InvalidMcpKey() => new(401, "MCP_KEY_INVALID", "MCP 凭据无效或已失效。");
    private static StoreFault McpDenied() => new(403, "MCP_SCOPE_DENIED", "此 Key 无权执行该操作。");

    private static string McpDigest(string? secret)
    {
        if (secret is not { Length: 69 } || !secret.StartsWith("tvpn_", StringComparison.Ordinal)) throw InvalidMcpKey();
        return CredentialHash.Digest(secret);
    }

    // 仅供审计标识已吊销或已过期的尝试，不授予工具执行权，也不刷新最近使用时间。
    public McpKey? FindMcpAuditKey(string? token)
    {
        if (token is not { Length: 69 } || !token.StartsWith("tvpn_", StringComparison.Ordinal)) return null;
        using var db = Open();
        return Rows(db, null, $"SELECT {McpKeyColumns} FROM mcp_keys k WHERE k.digest=$p0", ReadKey, CredentialHash.Digest(token)).SingleOrDefault();
    }

    public McpKey AuthenticateMcp(string? token)
    {
        using var db = Open();
        var settings = ReadMcpSettings(db, null);
        if (!settings.Enabled) throw new StoreFault(503, "MCP_STOPPED", "MCP 服务已停止。");
        string digest = McpDigest(token);
        var now = DateTimeOffset.UtcNow;
        var key = Rows(db, null, $"""
            SELECT {McpKeyColumns} FROM mcp_keys k WHERE k.digest=$p0 AND k.revoked_utc IS NULL
            AND (k.expires_utc IS NULL OR k.expires_utc>$p1)
            """, ReadKey, digest, now.ToString("O", CultureInfo.InvariantCulture)).SingleOrDefault() ?? throw InvalidMcpKey();
        // 最近使用时间按分钟合并，避免每次读工具都争用 VPN 主库写锁。
        string cutoff = now.AddMinutes(-1).ToString("O", CultureInfo.InvariantCulture);
        if (key.LastUsedUtc == null || string.CompareOrdinal(key.LastUsedUtc, cutoff) < 0)
            Run(db, null, "UPDATE mcp_keys SET last_used_utc=$p0 WHERE id=$p1 AND (last_used_utc IS NULL OR last_used_utc<$p2)",
                now.ToString("O", CultureInfo.InvariantCulture), Id(key.Id), cutoff);
        return key;
    }
}
