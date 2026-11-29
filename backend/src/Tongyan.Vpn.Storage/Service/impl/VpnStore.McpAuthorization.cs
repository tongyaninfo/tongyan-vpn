using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Storage.Service.impl;

public sealed partial class VpnStore
{
    // 作用域只在本进程的一次异步调用链内有效。凭据句柄无法作为管理员 Cookie 在 HTTP 上使用。
    private readonly AsyncLocal<McpToolOperation?> mcpOperation = new();

    public sealed class McpToolOperation : IDisposable
    {
        private readonly VpnStore owner;
        internal readonly string Digest;
        internal readonly string Tool;
        internal readonly bool Writes;
        internal readonly string Instance;
        internal readonly string? CallId;
        internal bool Disposed { get; private set; }
        public string KeyId { get; }
        public string Actor { get; }
        public string Credential { get; } = "mcp:" + Guid.NewGuid().ToString("N");
        internal McpToolOperation(VpnStore owner, McpKey key, string digest, string tool, bool writes, string instance, string? callId)
        {
            this.owner = owner; Digest = digest; Tool = tool; Writes = writes; Instance = instance; CallId = callId;
            KeyId = key.Id;
            Actor = "mcp:" + key.Id;
        }
        public void Dispose()
        {
            Disposed = true;
            if (ReferenceEquals(owner.mcpOperation.Value, this)) owner.mcpOperation.Value = null;
        }
    }

    public McpToolOperation BeginMcpTool(string token, string toolName, bool isWrite, string? expectedInstanceId, string? callId = null)
    {
        if (mcpOperation.Value != null) throw new InvalidOperationException("MCP 工具调用不可嵌套。");
        var key = AuthenticateMcp(token);
        var instance = GetMcpSettings().InstanceId;
        if ((isWrite || expectedInstanceId != null) && !string.Equals(instance, expectedInstanceId, StringComparison.Ordinal))
            throw new StoreFault(409, "MCP_INSTANCE_MISMATCH", "目标实例与当前实例不一致，请重新核对实例。");
        var op = new McpToolOperation(this, key, McpDigest(token), toolName, isWrite, instance, callId);
        using var db = Open();
        ValidateMcpGrant(db, null, op);
        mcpOperation.Value = op;
        return op;
    }

    private static void ValidateMcpGrant(SqliteConnection db, SqliteTransaction? tx, McpToolOperation op)
    {
        // 在写事务内重查开关、实例与不可变的工具授权，撤销和业务提交有确定的先后顺序。
        if (op.Disposed || One(db, tx, """
            SELECT 1 FROM mcp_keys k JOIN mcp_grants g ON g.key_id=k.id JOIN mcp_settings s ON s.id=1
            WHERE s.enabled=1 AND s.instance_id=$p0 AND k.id=$p1 AND k.digest=$p2 AND k.revoked_utc IS NULL
              AND (k.expires_utc IS NULL OR k.expires_utc>$p3) AND g.tool=$p4 AND g.is_write=$p5
              AND (g.is_write=0 OR k.mode='readwrite')
              AND ($p6 IS NULL OR EXISTS(SELECT 1 FROM mcp_grants b WHERE b.key_id=k.id AND b.tool=$p6 AND b.is_write=1))
            """, op.Instance, Id(op.KeyId), op.Digest, Now(), op.Tool, op.Writes, RequiredMcpBase(op.Tool)) == null) throw McpDenied();
    }

    // 组合工具同时委派业务写操作及其邮件通知；两个具体授权都必须存在。
    private static string? RequiredMcpBase(string tool) =>
        tool.EndsWith("_notify", StringComparison.Ordinal) ? tool[..^7] : null;

    private static string[] McpAuditTools(string action) => action switch
    {
        "session.disconnect.request" => ["vpn_session_disconnect"],
        "vpn.listener.request" => ["vpn_listener_apply", "vpn_backup_restore"],
        "syslog.test.request" => ["vpn_syslog_test"],
        "backup.download" => ["vpn_backup_download"],
        "backup.publish.authorize" => ["vpn_backup_create", "vpn_backup_import", "vpn_backup_restore"],
        "backup.remove.authorize" => ["vpn_backup_delete"],
        "backup.schedule.authorize" => ["vpn_backup_schedule_set"],
        _ => []
    };

    // 权限按实际字段差异判定：同一个 SaveUser 入口不能用普通用户编辑权修改管理员或重置口令。
    private void CheckMcpUserFields(UserInfo? old, UserRequest input, string? email, bool groupsChanged)
    {
        if (mcpOperation.Value is not { } op) return;
        var subject = (old?.Role ?? input.Role) == "Admin" ? "vpn_admin_" : "vpn_user_";
        string? requiredBase = RequiredMcpBase(op.Tool);
        if (input.SendEmail != (requiredBase != null)) throw McpDenied();
        string action = requiredBase ?? op.Tool;
        if (old == null)
        {
            if (action != subject + "create" || !input.Enabled || input.GroupIds.Length != 0 ||
                input.AllowMultiLogin == false || input.AllowIntraGroupAccess == false || input.AllowCrossGroupAccess == false)
                throw McpDenied();
            return;
        }
        bool profile = old.Username != input.Username || old.Email != email;
        bool access = groupsChanged || (input.AllowMultiLogin ?? old.AllowMultiLogin) != old.AllowMultiLogin ||
            (input.AllowIntraGroupAccess ?? old.AllowIntraGroupAccess) != old.AllowIntraGroupAccess ||
            (input.AllowCrossGroupAccess ?? old.AllowCrossGroupAccess) != old.AllowCrossGroupAccess;
        bool enabled = input.Enabled != old.Enabled;
        bool password = input.Password != null;
        bool role = old.Role != input.Role;
        bool matched = action == "vpn_user_set_role" || new[] { "profile", "set_access", "set_enabled", "reset_password" }
            .Any(suffix => action == subject + suffix);
        if (!matched || profile && action != subject + "profile" || access && action != subject + "set_access" ||
            enabled && action != subject + "set_enabled" || password && action != subject + "reset_password" ||
            role && action != "vpn_user_set_role") throw McpDenied();
    }
}
