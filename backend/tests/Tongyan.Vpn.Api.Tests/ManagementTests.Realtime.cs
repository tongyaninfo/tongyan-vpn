using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task RealtimeNegotiationRequiresCurrentAdminCsrfAndOrigin()
    {
        await using var app = await App(TemporaryDirectory());
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        const string negotiate = "realtime/negotiate?negotiateVersion=1";

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync(negotiate, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("realtime?access_token=example")).StatusCode);
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(negotiate, null)).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        client.DefaultRequestHeaders.Add("Origin", "https://foreign.example.test");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("realtime")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(negotiate, null)).StatusCode);
        client.DefaultRequestHeaders.Remove("Origin");
        client.DefaultRequestHeaders.Add("Origin", "https://localhost");
        using var response = await client.PostAsync(negotiate, null);
        response.EnsureSuccessStatusCode();
        var reply = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(reply.TryGetProperty("connectionToken", out _));
        Assert.Contains(reply.GetProperty("availableTransports").EnumerateArray(), row => row.GetProperty("transport").GetString() == "WebSockets");
    }

    [Theory]
    [InlineData("disconnect")]
    [InlineData("logout")]
    [InlineData("expired")]
    [InlineData("demoted")]
    public async Task RealtimeSocketReceivesCommittedChangesAndReleasesDisconnectedSessions(string end)
    {
        string path = TemporaryDirectory();
        await using var app = await App(path);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        var cookie = login.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        client.DefaultRequestHeaders.Add("Cookie", cookie);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        var web = app.GetTestServer().CreateWebSocketClient();
        web.ConfigureRequest = request =>
        {
            request.Headers["Cookie"] = cookie;
            request.Headers["Origin"] = "https://localhost";
        };
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var socket = await web.ConnectAsync(new Uri("wss://localhost/api/admin/v1/realtime"), deadline.Token);
        await socket.SendAsync(Encoding.UTF8.GetBytes("{\"protocol\":\"json\",\"version\":1}\u001e"), WebSocketMessageType.Text, true, deadline.Token);
        async Task<string[]?> NextRefresh()
        {
            byte[] buffer = new byte[4096];
            while (true)
            {
                var received = await socket.ReceiveAsync(buffer, deadline.Token);
                if (received.MessageType == WebSocketMessageType.Close) return null;
                foreach (var frame in Encoding.UTF8.GetString(buffer, 0, received.Count).Split('\u001e', StringSplitOptions.RemoveEmptyEntries))
                {
                    using var json = JsonDocument.Parse(frame);
                    if (json.RootElement.TryGetProperty("type", out var type) && type.GetInt32() == 7) return null;
                    if (json.RootElement.TryGetProperty("target", out var target) && target.GetString() == "refresh")
                        return json.RootElement.GetProperty("arguments")[0].Deserialize<string[]>()!;
                }
            }
        }
        Assert.Equal(["overview", "sessions", "traffic", "sessionAudit"], Assert.IsType<string[]>(await NextRefresh()));
        await Data(await client.PostAsJsonAsync("groups", Group()));
        Assert.Equal(["overview", "sessions", "sessionAudit"], Assert.IsType<string[]>(await NextRefresh()));
        var worker = app.Services.GetRequiredService<AdminRealtimeWorker>();
        Assert.Equal(1, worker.ConnectionCount);
        if (end == "disconnect") await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "", deadline.Token);
        else
        {
            if (end == "logout") await Data(await client.PostAsync("auth/logout", null));
            else
            {
                // 保留原 token 行，分别验证到期时间及当前角色都在推送前复核。
                using var db = new SqliteConnection(new SqliteConnectionStringBuilder
                    { DataSource = Path.Combine(path, "vpn.sqlite3"), Pooling = false }.ToString());
                db.Open();
                using var command = db.CreateCommand();
                command.CommandText = end == "expired"
                    ? "UPDATE admin_sessions SET expires_utc='2000-01-01T00:00:00.0000000+00:00'"
                    : "UPDATE users SET role='User' WHERE username='operator'";
                Assert.Equal(1, command.ExecuteNonQuery());
            }
            // 失效后只允许 SignalR 关闭帧/连接中断，拒绝新的刷新事件。
            try { Assert.Null(await NextRefresh()); }
            catch (WebSocketException) { }
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("realtime/negotiate", null)).StatusCode);
        }
        while (worker.ConnectionCount != 0) await Task.Delay(20, deadline.Token);
    }

    [Fact]
    public async Task RealtimeLongPollingRetainsOriginalCookieAndChecksCsrfOnSend()
    {
        await using var app = await App(TemporaryDirectory());
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        string csrf = identity.GetProperty("csrfToken").GetString()!;
        client.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        using var negotiate = await client.PostAsync("realtime/negotiate?negotiateVersion=1", null);
        var id = (await negotiate.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("connectionToken").GetString()!;
        string route = "realtime?id=" + Uri.EscapeDataString(id);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        (await client.GetAsync(route, deadline.Token)).EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Remove("X-CSRF-Token");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync(route, null)).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        using var handshake = new StringContent("{\"protocol\":\"json\",\"version\":1}\u001e");
        (await client.PostAsync(route, handshake, deadline.Token)).EnsureSuccessStatusCode();
        while (true)
        {
            string frames = await client.GetStringAsync(route, deadline.Token);
            if (frames.Contains("\"target\":\"refresh\"") && frames.Contains("\"sessionAudit\"")) break;
        }
        (await client.DeleteAsync(route, deadline.Token)).EnsureSuccessStatusCode();
    }

    [Fact]
    public void RealtimeTopicsFollowReportedSamplesMembershipAndAuditHealth()
    {
        var at = DateTimeOffset.UnixEpoch;
        var health = new SessionAuditPersistenceStatus(0, 0, 0, null);
        var online = new AdminRealtimeWorker.Snapshot(1, true, at, 4, health);
        Assert.Empty(online.ChangesSince(online));
        Assert.Equal(["sessions", "traffic"], (online with { Latest = at.AddSeconds(1) }).ChangesSince(online));
        Assert.Equal(["overview", "sessions"], (online with { Online = 5 }).ChangesSince(online));
        Assert.Equal(["sessionAudit"], (online with { Audit = health with { WriteFailures = 1 } }).ChangesSince(online));
        var idle = online with { Online = 0 };
        Assert.Equal(["traffic"], (idle with { Latest = at.AddSeconds(1) }).ChangesSince(idle));
        var offline = new AdminRealtimeWorker.Snapshot(1, false, null, null, null);
        Assert.Equal(["overview", "sessions", "traffic", "sessionAudit"], offline.ChangesSince(online));
        Assert.Equal(["overview", "sessions", "traffic", "sessionAudit"], online.ChangesSince(offline));
    }
}
