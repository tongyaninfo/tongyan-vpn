using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class McpStoreTests
{
    private static (VpnStore Store, string Cookie) Create()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-mcp-store-").FullName);
        store.Migrate();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        store.Setup(new("测试专线", 443, "owner", password));
        return (store, store.LoginAdmin("owner", password, "localhost")!.Cookie);
    }

    private static McpIssuedKey Issue(VpnStore store, string cookie, string scope = "vpn_user_create", bool writes = true)
    {
        return store.CreateMcpKey(new("隔离工具", writes ? "readwrite" : "read", [scope], null),
            new Dictionary<string, bool> { { scope, writes } }, "owner", cookie);
    }

    [Fact]
    public void KeyLifeCycleChecksActualTransactionAndScopeAndDoesNotLeakToConfigBackup()
    {
        var (store, cookie) = Create();
        var config = store.GetMcpSettings();
        Assert.False(config.Enabled);
        var issued = Issue(store, cookie);
        Assert.Null(issued.Key.ExpiresUtc);
        Assert.Throws<StoreFault>(() => store.AuthenticateMcp(issued.Secret));
        store.UpdateMcpSettings(true, 10, config.Revision, "owner", cookie);
        Assert.Equal(issued.Key.Id, store.AuthenticateMcp(issued.Secret).Id);
        Assert.Throws<StoreFault>(() => store.BeginMcpTool(issued.Secret, "vpn_admin_create", true, config.InstanceId));
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.BeginMcpTool(issued.Secret, "vpn_user_create", true, "other")).Status);
        var secondary = new VpnStore(store.DataDirectory);
        using (var operation = store.BeginMcpTool(issued.Secret, "vpn_user_create", true, config.InstanceId))
        {
            string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var input = new UserRequest("new-user", "User", true, [], password);
            Assert.Equal("User", store.SaveUser(null, input, operation.Actor, operation.Credential).Role);
            Assert.Equal(403, Assert.Throws<StoreFault>(() => store.SaveUser(null, input with { Username = "new-admin", Role = "Admin" },
                operation.Actor, operation.Credential)).Status);
            Assert.Throws<StoreFault>(() => store.DeleteGroup("1", 1, operation.Actor, operation.Credential));
            secondary.RevokeMcpKey(issued.Key.Id, 1, "owner", cookie);
            Assert.Equal(403, Assert.Throws<StoreFault>(() => store.SaveUser(null, input with { Username = "another-user" },
                operation.Actor, operation.Credential)).Status);
        }
        Assert.Equal(401, Assert.Throws<StoreFault>(() => store.AuthenticateMcp(issued.Secret)).Status);
        Assert.Equal(issued.Key.Id, store.FindMcpAuditKey(issued.Secret)?.Id);
        Assert.Throws<StoreFault>(() => store.DeleteMcpKey(issued.Key.Id, 1, "owner", cookie));
        store.DeleteMcpKey(issued.Key.Id, 2, "owner", cookie);
        Assert.Empty(store.ListMcpKeys().Items);
        Assert.Null(store.FindMcpAuditKey(issued.Secret));
    }

    [Fact]
    public void DuplicateWritesAreFencedAndAuditRemainsEncryptedAndQueryableAfterKeyRemoval()
    {
        var (store, cookie) = Create();
        var settings = store.UpdateMcpSettings(true, 3, 1, "owner", cookie);
        var key = Issue(store, cookie);
        Assert.Throws<StoreFault>(() => store.DeleteMcpKey(key.Key.Id, 1, "owner", cookie));
        var call = new McpCallStart(settings.InstanceId, settings.InstanceName, "198.51.100.3", "POST",
            "https://vpn.example.test/mcp?request=1", "Authorization: Bearer " + key.Secret, "原始请求\n第二行", "127.0.0.1");
        var callId = store.BeginMcpCall(call);
        const string tool = "vpn_user_create";
        store.IdentifyMcpCall(callId, key.Key.Id, key.Key.Name, "tools/call", tool);
        string operationId = Guid.NewGuid().ToString("D");
        using (var operation = store.BeginMcpTool(key.Secret, tool, true, settings.InstanceId, callId))
        {
            store.ReserveMcpOperation(key.Key.Id, operationId, tool, callId);
            Assert.Equal("MCP_OPERATION_REPLAY", Assert.Throws<StoreFault>(() => store.ReserveMcpOperation(key.Key.Id, operationId, tool, callId)).Code);
            Assert.Throws<StoreFault>(() => store.ReadMcpCall(callId, "owner", cookie));
            string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            store.SaveUser(null,new("mcp-created","User",true,[],password),operation.Actor,operation.Credential);
        }
        store.FinishMcpCall(callId, key.Key.Id, key.Key.Name, "tools/call", tool, 200, true, "application/json", "完整响应");
        Assert.Throws<StoreFault>(() => store.FinishMcpCall(callId, null, null, null, null, 500, false, "", "覆盖"));
        store.RevokeMcpKey(key.Key.Id, 1, "owner", cookie);
        store.DeleteMcpKey(key.Key.Id, 2, "owner", cookie);
        var summary = Assert.Single(store.ListMcpCalls(keyId: key.Key.Id, tool: tool, sourceIp: "198.51.100.3", success: true).Items);
        Assert.Equal(key.Key.Name, summary.KeyName);
        Assert.Equal(200, summary.Status);
        var detail = store.ReadMcpCall(callId, "owner", cookie);
        var business = Assert.Single(store.ListAudit().Items, x => x.Action == "user.create");
        Assert.Equal(business.Id,Assert.Single(detail.BusinessAuditIds));
        Assert.Equal(callId,Assert.Single(store.ListMcpCalls(tool:"tools/call").Items).Id);
        Assert.Equal((call.RequestHeaders, call.RequestBody, "完整响应", call.PeerIp), (detail.RequestHeaders, detail.RequestBody, detail.ResponseBody, detail.PeerIp));
        Assert.Contains(store.ListAudit().Items, x => x.Action == "mcp.call.inspect" && x.Target == callId);
        foreach (var path in Directory.EnumerateFiles(store.DataDirectory, "vpn*.sqlite3*"))
            Assert.False(File.ReadAllBytes(path).AsSpan().IndexOf(Encoding.UTF8.GetBytes(key.Secret)) >= 0);
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(store.DataDirectory, "mcp-audit.wrap")));
        Assert.Equal(0, store.PruneMcpCalls(DateTimeOffset.UtcNow.AddDays(2)));
        Assert.Equal(1, store.PruneMcpCalls(DateTimeOffset.UtcNow.AddDays(4)));
        Assert.Empty(store.ListMcpCalls().Items);
    }

    [Fact]
    public void SameTitleAndConfigRestoreKeepSeparateInstallationsAndIndependentAccess()
    {
        var (source, sourceCookie) = Create();
        var (target, targetCookie) = Create();
        var sourceSettings = source.UpdateMcpSettings(true, 10, 1, "owner", sourceCookie);
        var targetSettings = target.UpdateMcpSettings(true, 60, 1, "owner", targetCookie);
        var sourceKey = Issue(source, sourceCookie);
        var targetKey = Issue(target, targetCookie);
        Assert.Equal(sourceSettings.InstanceName, targetSettings.InstanceName);
        Assert.NotEqual(sourceSettings.InstanceId, targetSettings.InstanceId);
        Assert.Throws<StoreFault>(() => target.AuthenticateMcp(sourceKey.Secret));
        var data = source.ExportSettingsBackup("owner", sourceCookie, "json") with { Title = "已改名" };
        var preview = target.PreviewSettingsBackup(data, "owner", targetCookie);
        target.ImportSettingsBackup(data, "owner", targetCookie, preview.State, "json", Guid.NewGuid().ToString());
        var restored = target.GetMcpSettings();
        Assert.Equal(("已改名", targetSettings.InstanceId, 60), (restored.InstanceName, restored.InstanceId, restored.RetentionDays));
        Assert.Equal(targetKey.Key.Id, target.AuthenticateMcp(targetKey.Secret).Id);
        Assert.Null(target.FindMcpAuditKey(sourceKey.Secret));
    }

    [Fact]
    public void ReadOnlyExpiryAndInvalidGrantFailWithoutAuthorizingAnything()
    {
        var (store, cookie) = Create();
        var settings = store.UpdateMcpSettings(true, 30, 1, "owner", cookie);
        var catalog = new Dictionary<string, bool> { { "vpn_overview", false }, { "vpn_port_configure", true } };
        var read = new McpNewKey("只读", "read", ["vpn_overview"], null);
        Assert.Throws<StoreFault>(() => store.CreateMcpKey(read with { Scopes = ["vpn_unknown"] }, catalog, "owner", cookie));
        Assert.Throws<StoreFault>(() => store.CreateMcpKey(read with { Scopes = ["vpn_port_configure"] }, catalog, "owner", cookie));
        Assert.Throws<StoreFault>(() => store.CreateMcpKey(read with { ExpiresUtc = DateTimeOffset.UtcNow.AddDays(-1) }, catalog, "owner", cookie));
        var key = store.CreateMcpKey(read, catalog, "owner", cookie);
        Assert.Throws<StoreFault>(() => store.BeginMcpTool(key.Secret, "vpn_overview", true, settings.InstanceId));
        using (var op = store.BeginMcpTool(key.Secret, "vpn_overview", false, settings.InstanceId))
            Assert.Throws<StoreFault>(() => store.UpdateSettings(new("bad", 443, 1), op.Actor, op.Credential));
        // 在专属合成库模拟时钟越过有效期，避免基于短暂 sleep 的不确定结果。
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(store.DataDirectory, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "UPDATE mcp_keys SET expires_utc='2020-01-01T00:00:00.0000000+00:00'";
        cmd.ExecuteNonQuery();
        Assert.Throws<StoreFault>(() => store.AuthenticateMcp(key.Secret));
    }

    [Fact]
    public void AccountMailRequiresBothGrantsAndTheCorrectOperation()
    {
        var (store, cookie) = Create();
        var settings = store.UpdateMcpSettings(true, 30, 1, "owner", cookie);
        const string create = "vpn_user_create";
        const string notify = "vpn_user_create_notify";
        var catalog = new Dictionary<string,bool> { [create] = true, [notify] = true };
        var request = new McpNewKey("账号邮件测试","readwrite",[notify],null);
        Assert.Equal(400,Assert.Throws<StoreFault>(()=>store.CreateMcpKey(request,catalog,"owner",cookie)).Status);
        var key = store.CreateMcpKey(request with { Scopes = [create,notify] },catalog,"owner",cookie);
        var input = new UserRequest("mail-user","User",true,[],Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
        using (var operation = store.BeginMcpTool(key.Secret,create,true,settings.InstanceId))
            Assert.Equal(403,Assert.Throws<StoreFault>(()=>store.SaveUser(null,input with {SendEmail=true},
                operation.Actor,operation.Credential)).Status);
        using (var operation = store.BeginMcpTool(key.Secret,notify,true,settings.InstanceId))
        {
            Assert.Equal(403,Assert.Throws<StoreFault>(()=>store.SaveUser(null,input,operation.Actor,operation.Credential)).Status);
            var created = store.SaveUser(null,input with {SendEmail=true},operation.Actor,operation.Credential);
            Assert.Equal("no-email",created.EmailNotificationStatus);
        }
    }
}
