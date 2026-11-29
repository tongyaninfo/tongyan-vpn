using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task SessionAuditDrilldownAndLiveRetentionUseSessionIdentity()
    {
        string path = TemporaryDirectory(), password = Password();
        await using var app = await App(path, b => b.Configuration["Vpn:HistoryRetentionDays"] = "30");
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        // 框架默认的请求起止日志包含查询串，审计筛选条件不应被额外复制进宿主日志。
        var requestLog = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Microsoft.AspNetCore.Hosting.Diagnostics");
        Assert.False(requestLog.IsEnabled(LogLevel.Information));
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        const string history = "session-history", retention = "settings/session-retention";
        foreach (var route in new[] { history, history + "/accounts", history + "/301/resources", history + "/collection-status", retention })
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(route)).StatusCode);
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var admin = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        var initial = await Data(await http.GetAsync(retention));
        Assert.Equal(30, initial.GetProperty("days").GetInt32());
        int revision = initial.GetProperty("revision").GetInt32();
        var shorten = new SessionAuditRetentionRequest(1, revision, true);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsJsonAsync(retention, shorten)).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(retention, shorten with { Confirmed = false })).StatusCode);

        var store = new VpnStore(path);
        var group = store.SaveGroup(null, Group(), "operator");
        string memberPassword = Password();
        var user = store.SaveUser(null, new("member", "User", true, [group.Id], memberPassword), "operator");
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await http.PostAsJsonAsync("auth/login", new LoginRequest(user.Username, memberPassword))).StatusCode);
        var minute = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 60 * 60 - 60);
        var first = new TunnelSessionInfo("301", user.Id, user.Username, group.Name, "10.33.0.2", "203.0.113.20",
            minute.AddDays(-4), 0, 0);
        var second = first with { Id = "302", Address = "10.33.0.3" };
        store.StartTunnel(first, group.Revision, user.Revision, true);
        store.StartTunnel(second, group.Revision, user.Revision, true);
        SessionResourceSlice Slice(string id, string target, DateTimeOffset at, int count) =>
            new(id, at, target, at.AddSeconds(1), at.AddSeconds(2), count, count * 100L);
        store.WriteSessionAuditBatch(new(first.Id, 1, [
            Slice(first.Id, "10.33.1.7", minute.AddDays(-3), 20),
            Slice(first.Id, "10.33.1.8", minute, 1)
        ]));
        store.WriteSessionAuditBatch(new(second.Id, 1, [
            Slice(second.Id, "10.33.1.8", minute, 5),
            Slice(second.Id, "10.33.1.9", minute, 2)
        ]));
        store.EndTunnel(second, "client-disconnected", true);
        async Task<JsonElement> Get(string route) => await Data(await http.GetAsync(route));
        async Task<JsonElement> Targets(string id) =>
            (await Get($"{history}/{id}/resources")).GetProperty("resources").GetProperty("items");
        var accounts = await Get($"{history}/accounts?username=member&sourceIp=203.0.113.20");
        var account = Assert.Single(accounts.GetProperty("items").EnumerateArray());
        Assert.Equal(user.Id, account.GetProperty("userId").GetString());
        Assert.Equal(2, account.GetProperty("sessionCount").GetInt32());
        var reverse = await Get($"{history}?userId={user.Id}&targetIp=10.33.1.9");
        Assert.Equal(second.Id, Assert.Single(reverse.GetProperty("items").EnumerateArray()).GetProperty("id").GetString());
        Assert.Equal(1, (await Targets(first.Id)).EnumerateArray().Single(x => x.GetProperty("targetIp").GetString() == "10.33.1.8").GetProperty("packets").GetInt32());
        Assert.Equal(5, (await Targets(second.Id)).EnumerateArray().Single(x => x.GetProperty("targetIp").GetString() == "10.33.1.8").GetProperty("packets").GetInt32());
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync(history + "?from=2026-01-01")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync(history + "?targetIp=127.1")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync(history + "/999/resources")).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await http.GetAsync(history + "/collection-status")).StatusCode);

        // 释放后另一条会话复用第二端的隧道地址，且组随后改名。旧访问和旧组名必须保留在原会话。
        var reconnect = second with { Id = "303", StartedAt = minute };
        store.StartTunnel(reconnect, group.Revision, user.Revision, true);
        store.WriteSessionAuditBatch(new(reconnect.Id, 1, [Slice(reconnect.Id, "10.33.1.10", minute, 4)]));
        store.SaveGroup(group.Id, Group() with { Name = "new-name", Revision = group.Revision }, "operator");
        var previous = await Get($"{history}/{second.Id}/resources");
        Assert.Equal(group.Name, previous.GetProperty("session").GetProperty("groupName").GetString());
        Assert.Equal("10.33.1.10", Assert.Single((await Targets(reconnect.Id)).EnumerateArray()).GetProperty("targetIp").GetString());
        Assert.DoesNotContain((await Targets(second.Id)).EnumerateArray(), row => row.GetProperty("targetIp").GetString() == "10.33.1.10");

        // 确认后由运行中的后台任务物理清理，读取同一个 SQLite 库验证，无需重启 API 或手动调用清理器。
        var saved = await Data(await http.PutAsJsonAsync(retention, shorten));
        Assert.Equal(revision + 1, saved.GetProperty("revision").GetInt32());
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(path, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var count = db.CreateCommand();
        count.CommandText = "SELECT count(*) FROM session_resources WHERE target_ip = '10.33.1.7'";
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (Convert.ToInt64(count.ExecuteScalar()) > 0) await Task.Delay(20, limit.Token);
        var kept = Assert.Single((await Targets(first.Id)).EnumerateArray());
        Assert.Equal("10.33.1.8", kept.GetProperty("targetIp").GetString());
        Assert.Equal(2, (await Targets(second.Id)).GetArrayLength());
        Assert.Null(store.ListHistory().Items.Single(s => s.Id == first.Id).EndedAt);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(retention, shorten)).StatusCode);
        Assert.Contains(store.ListAudit().Items, e => e.Action == "session.retention.update" && e.Actor == "operator");

        // 在测试库模拟可靠审计写入失败。设置更新必须与操作记录一起回滚。
        using var failAudit = db.CreateCommand();
        failAudit.CommandText = """
            CREATE TRIGGER fail_retention_audit BEFORE INSERT ON audit WHEN NEW.action='session.retention.update'
            BEGIN SELECT RAISE(ABORT,'simulated audit failure'); END;
            """;
        failAudit.ExecuteNonQuery();
        var extend = new SessionAuditRetentionRequest(10, saved.GetProperty("revision").GetInt32());
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await http.PutAsJsonAsync(retention, extend)).StatusCode);
        Assert.Equal(saved.GetRawText(), (await Get(retention)).GetRawText());
    }
}
