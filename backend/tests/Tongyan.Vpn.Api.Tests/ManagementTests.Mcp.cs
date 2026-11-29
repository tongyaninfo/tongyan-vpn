using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    private static async Task<JsonElement> InitializeMcp(HttpClient admin)
    {
        var password = Password();
        await Data(await admin.PostAsJsonAsync("setup", Setup(password)));
        using var login = await admin.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        admin.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        admin.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        var settings = await Data(await admin.GetAsync("mcp/settings"));
        Assert.False(settings.GetProperty("enabled").GetBoolean());
        return await Data(await admin.PutAsJsonAsync("mcp/settings", new { enabled = true, retentionDays = 30, revision = settings.GetProperty("revision").GetInt32() }));
    }

    private static async Task<JsonElement> Issue(HttpClient admin, string mode, params string[] scopes) =>
        await Data(await admin.PostAsJsonAsync("mcp/keys", new { name = "离线验证", mode, scopes }));

    private static async Task<McpClient> ConnectMcp(HttpClient http, string secret)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        return await McpClient.CreateAsync(
        new HttpClientTransport(new HttpClientTransportOptions
        {
            Endpoint = new Uri(http.BaseAddress!, "/mcp"), TransportMode = HttpTransportMode.StreamableHttp,
            AdditionalHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer " + secret }
        }, http), cancellationToken: deadline.Token);
    }

    [Fact]
    public async Task SameNameInstancesValidateIdentityAndScopedToolsThroughOfficialClient()
    {
        await using var first = await App(TemporaryDirectory());
        await using var second = await App(TemporaryDirectory());
        using var a = first.GetTestClient();
        using var b = second.GetTestClient();
        a.BaseAddress = b.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var s = await InitializeMcp(a);
        var other = await InitializeMcp(b);
        string instanceId = s.GetProperty("instanceId").GetString()!;
        string otherId = other.GetProperty("instanceId").GetString()!;
        Assert.NotEqual(instanceId, otherId);

        var issued = await Issue(a, "read", "vpn_users_list");
        string token = issued.GetProperty("secret").GetString()!;
        using var transport = first.GetTestClient();
        transport.BaseAddress = new Uri("https://localhost");
        await using var agent = await ConnectMcp(transport, token);
        var otherKey = await Issue(b, "read", "vpn_instance_identity");
        using var otherTransport = second.GetTestClient();
        otherTransport.BaseAddress = new Uri("https://localhost");
        await using var otherAgent = await ConnectMcp(otherTransport, otherKey.GetProperty("secret").GetString()!);
        Assert.Equal(agent.ServerInfo!.Title, otherAgent.ServerInfo!.Title);
        Assert.NotEqual(agent.ServerInfo.Name, otherAgent.ServerInfo.Name);
        var otherIdentity = await otherAgent.CallToolAsync("vpn_instance_identity", new Dictionary<string,object?>());
        Assert.Equal(otherId, otherIdentity.StructuredContent!.Value.GetProperty("instanceId").GetString());
        Assert.Equal(s.GetProperty("instanceName").GetString(), agent.ServerInfo!.Title);
        Assert.Contains(instanceId, agent.ServerInstructions);
        Assert.Contains(s.GetProperty("instanceName").GetString()!, agent.ServerInstructions);
        Assert.Equal("vpn_users_list", Assert.Single(await agent.ListToolsAsync()).Name);
        var args = new Dictionary<string, object?> { ["expectedInstanceId"] = instanceId };
        var ok = await agent.CallToolAsync("vpn_users_list", args);
        Assert.False(ok.IsError);
        Assert.Equal(instanceId, ok.StructuredContent!.Value.GetProperty("instanceId").GetString());
        Assert.True((await agent.CallToolAsync("vpn_user_create", args)).IsError);
        args["expectedInstanceId"] = otherId;
        var wrong = await agent.CallToolAsync("vpn_users_list", args);
        Assert.Equal("MCP_INSTANCE_MISMATCH", wrong.StructuredContent!.Value.GetProperty("code").GetString());
        var id = issued.GetProperty("key").GetProperty("id").GetString()!;
        var revision = issued.GetProperty("key").GetProperty("revision").GetInt32();
        Assert.Equal(HttpStatusCode.Conflict, (await a.DeleteAsync($"mcp/keys/{id}?revision={revision}")).StatusCode);
        await Data(await a.PostAsJsonAsync($"mcp/keys/{id}/revoke", new { revision }));
        var revoked = (await Data(await a.GetAsync("mcp/keys"))).GetProperty("items")[0];
        await Data(await a.DeleteAsync($"mcp/keys/{id}?revision={revoked.GetProperty("revision").GetInt32()}"));
        var calls = (await Data(await a.GetAsync($"mcp/calls?keyId={id}&success=false"))).GetProperty("items");
        string call = calls.EnumerateArray().First(x => x.GetProperty("tool").GetString() == "vpn_users_list").GetProperty("id").GetString()!;
        var detail = await Data(await a.GetAsync($"mcp/calls/{call}"));
        // 比较断言只返回布尔结果，测试失败时也不将合成凭据写入日志。
        using var savedHeaders = JsonDocument.Parse(detail.GetProperty("requestHeaders").GetString()!);
        bool sameAuthorization = savedHeaders.RootElement.GetProperty("Authorization")[0].GetString() == "Bearer " + token;
        Assert.True(sameAuthorization);
        Assert.Contains("MCP_INSTANCE_MISMATCH", detail.GetProperty("responseBody").GetString());
        Assert.Contains(otherId, detail.GetProperty("requestBody").GetString());
        await Data(await b.PutAsJsonAsync("settings", new SettingsRequest("第二套更名", 1443, 1)));
        await using var renamed = await ConnectMcp(otherTransport, otherKey.GetProperty("secret").GetString()!);
        Assert.Equal("第二套更名", renamed.ServerInfo!.Title);
        Assert.Equal(otherAgent.ServerInfo.Name, renamed.ServerInfo.Name);
    }

    [Fact]
    public async Task LegacyInitializeAndHttpEntryRespectStopAndRejectAdminCookies()
    {
        await using var app = await App(TemporaryDirectory(), b => b.Configuration["Vpn:McpHttpPort"] = "18444");
        using var admin = app.GetTestClient();
        admin.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var settings = await InitializeMcp(admin);
        var key = await Issue(admin, "read", "vpn_instance_identity");
        var secret = key.GetProperty("secret").GetString()!;
        using var plain = new HttpClient(app.GetTestServer().CreateHandler(c => c.Connection.LocalPort = 18444)) { BaseAddress = new Uri("http://localhost:18444/") };
        plain.DefaultRequestHeaders.Accept.ParseAdd("application/json, text/event-stream");
        plain.DefaultRequestHeaders.TryAddWithoutValidation("Cookie", admin.DefaultRequestHeaders.GetValues("Cookie"));
        object handshake = new { jsonrpc = "2.0", id = 1, method = "initialize", @params = new { protocolVersion = "2025-11-25", capabilities = new { }, clientInfo = new { name = "interop-test", version = "1" } } };
        Assert.Equal(HttpStatusCode.Unauthorized, (await plain.PostAsJsonAsync("mcp", handshake)).StatusCode);
        plain.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        using var init = await plain.PostAsJsonAsync("mcp", handshake);
        init.EnsureSuccessStatusCode();
        Assert.Contains("2025-11-25", await init.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await plain.GetAsync("api/admin/v1/mcp/settings")).StatusCode);
        plain.DefaultRequestHeaders.Add("Origin", "https://different.example.test");
        Assert.Equal(HttpStatusCode.Forbidden, (await plain.PostAsJsonAsync("mcp", handshake)).StatusCode);
        plain.DefaultRequestHeaders.Remove("Origin");
        await Data(await admin.PutAsJsonAsync("mcp/settings", new { enabled = false, retentionDays = 30, revision = settings.GetProperty("revision").GetInt32() }));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await plain.PostAsJsonAsync("mcp", handshake)).StatusCode);
    }

    [Fact]
    public async Task RetryOfWriteReturnsOriginalCallReferenceWithoutRepeatingAction()
    {
        await using var app = await App(TemporaryDirectory());
        using var admin = app.GetTestClient();
        admin.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var settings = await InitializeMcp(admin);
        var key = await Issue(admin, "readwrite", "vpn_user_create");
        using var wire = app.GetTestClient();
        wire.BaseAddress = new Uri("https://localhost");
        await using var agent = await ConnectMcp(wire, key.GetProperty("secret").GetString()!);
        var arguments = new Dictionary<string, object?> { ["expectedInstanceId"] = settings.GetProperty("instanceId").GetString(),
            ["username"] = "mcp-user", ["password"] = Password(), ["operationId"] = Guid.NewGuid().ToString() };
        var result = await agent.CallToolAsync("vpn_user_create", arguments);
        Assert.False(result.IsError, result.IsError == true ? result.StructuredContent?.GetRawText() : null);
        var replay = await agent.CallToolAsync("vpn_user_create", arguments);
        Assert.True(replay.IsError);
        Assert.Equal("MCP_OPERATION_REPLAY", replay.StructuredContent!.Value.GetProperty("code").GetString());
        Assert.Contains(result.StructuredContent!.Value.GetProperty("callId").GetString()!, replay.StructuredContent.Value.GetProperty("message").GetString());
    }

    [Fact]
    public async Task UnavailableAuditBlocksTheToolAndReportsTheFaultToAdministrators()
    {
        var path = TemporaryDirectory();
        await using var app = await App(path);
        using var admin = app.GetTestClient();
        admin.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var settings = await InitializeMcp(admin);
        var issued = await Issue(admin, "readwrite", "vpn_user_create");
        Directory.CreateDirectory(Path.Combine(path, "vpn-mcp-audit.sqlite3"));
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Authorization = new("Bearer", issued.GetProperty("secret").GetString());
        var request = new { jsonrpc = "2.0", id = 1, method = "tools/call", @params = new { name = "vpn_user_create",
            arguments = new { username = "blocked-user", password = Password(), expectedInstanceId = settings.GetProperty("instanceId").GetString(), operationId = Guid.NewGuid() } } };
        using var failed = await client.PostAsJsonAsync("/mcp", request);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
        Assert.Contains("MCP_AUDIT_UNAVAILABLE", await failed.Content.ReadAsStringAsync());
        Assert.Equal(JsonValueKind.String, (await Data(await admin.GetAsync("mcp/settings"))).GetProperty("auditError").ValueKind);
        Assert.Equal(1, (await Data(await admin.GetAsync("users"))).GetProperty("total").GetInt32());
    }

    [Fact]
    public async Task AuthenticationLimitAndTrustedProxyAddressAreIncludedInAudit()
    {
        await using var app = await App(TemporaryDirectory(), b =>
        {
            b.Configuration["Vpn:McpTrustedProxies"] = "192.0.2.10";
            b.Services.AddSingleton<TimeProvider>(new ScheduleClock(DateTimeOffset.UtcNow));
        });
        using var admin = app.GetTestClient();
        admin.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await InitializeMcp(admin);
        using var trusted = new HttpClient(app.GetTestServer().CreateHandler(c => c.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.10")))
            { BaseAddress = new Uri("https://localhost") };
        trusted.DefaultRequestHeaders.Add("X-Forwarded-For", "192.0.2.20, 198.51.100.30");
        // 来源来自最靠近服务端的不可信一跳；前面可由客户端任意填写的地址仅保留在原始头部。
        object rpc = new { jsonrpc = "2.0", id = 1, method = "ping" };
        for (int i = 0; i < 60; i++)
        {
            using var denied = await trusted.PostAsJsonAsync("/mcp", rpc);
            Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        }
        using var limited = await trusted.PostAsJsonAsync("/mcp", rpc);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        var rows = await Data(await admin.GetAsync("mcp/calls?sourceIp=198.51.100.30"));
        Assert.Equal(61, rows.GetProperty("total").GetInt32());
        var row = rows.GetProperty("items")[0];
        var details = await Data(await admin.GetAsync("mcp/calls/" + row.GetProperty("id").GetString()));
        Assert.Equal("192.0.2.10", details.GetProperty("peerIp").GetString());
        Assert.Contains("MCP_RATE_LIMIT", details.GetProperty("responseBody").GetString());
    }
}
