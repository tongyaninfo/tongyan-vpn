using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task IPLocationRequiresAuthenticationAndResolvesAsynchronouslyWithConfiguredProvider()
    {
        string directory = TemporaryDirectory();
        string password = Password();
        var upstream = new LocationProvider();
        await using var app = await App(directory, builder =>
        {
            // 手动设置服务端落点，仅使用合成上游验证客户端查询次数。
            builder.Configuration["Vpn:Map:Server:Latitude"] = "31.2";
            builder.Configuration["Vpn:Map:Server:Longitude"] = "121.4";
            builder.Services.AddSingleton(_ => new TongYanIPLocation(new HttpClient(upstream)));
        });
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        const string route = "settings/ip-location";
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(route)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("ip-location/server")).StatusCode);
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        http.DefaultRequestHeaders.Add("Cookie", Assert.Single(login.Headers.GetValues("Set-Cookie")).Split(';')[0]);
        var server = await Data(await http.GetAsync("ip-location/server"));
        Assert.Equal("ready", server.GetProperty("status").GetString());
        Assert.Equal("coordinates", server.GetProperty("source").GetString());
        Assert.Equal(31.2, server.GetProperty("latitude").GetDouble());
        Assert.Equal(121.4, server.GetProperty("longitude").GetDouble());
        var initial = await Data(await http.GetAsync(route));
        Assert.False(initial.GetProperty("enabled").GetBoolean());
        Assert.Equal("CZ88", initial.GetProperty("database").GetString());
        Assert.Equal("ip.tongyaninfo.com", initial.GetProperty("host").GetString());
        var next = new { enabled = true, protocol = "https", host = "location.example", port = 443, database = "geolite2", timeoutSeconds = 10, revision = 1 };
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsJsonAsync(route, next)).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", (await Data(login)).GetProperty("csrfToken").GetString());
        Task<HttpResponseMessage> Resolve() => http.PostAsJsonAsync("ip-location/resolve", new { ips = new[] { "8.8.8.8", "127.0.0.1", "10.20.0.1" } });
        Assert.False((await Data(await Resolve())).GetProperty("enabled").GetBoolean());
        Assert.Equal(0, upstream.Requests);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(route, next with { host = "a/b" })).StatusCode);
        var saved = await Data(await http.PutAsJsonAsync(route, next));
        Assert.Equal(2, saved.GetProperty("revision").GetInt64());
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(route, next)).StatusCode);
        var items = (await Data(await Resolve())).GetProperty("items");
        Assert.Equal("pending", items[0].GetProperty("status").GetString());
        Assert.Equal("reserved", items[1].GetProperty("status").GetString());
        Assert.Equal("private", items[2].GetProperty("status").GetString());
        await upstream.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("pending", (await Data(await Resolve())).GetProperty("items")[0].GetProperty("status").GetString());
        Assert.Equal(1, upstream.Requests);
        upstream.Complete.SetResult();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        do
        {
            items = (await Data(await Resolve())).GetProperty("items");
            if (items[0].GetProperty("status").GetString() == "resolved") break;
            await Task.Delay(10, timeout.Token);
        } while (true);
        Assert.Equal("示例省 · 示例市", items[0].GetProperty("displayName").GetString());
        Assert.Equal(1, upstream.Requests);
        await Data(await http.PutAsJsonAsync(route, next with { enabled = false, revision = 2 }));
        Assert.False((await Data(await Resolve())).GetProperty("enabled").GetBoolean());
        var store = new VpnStore(directory);
        Assert.False(store.GetIPLocationSettings().Enabled);
        Assert.Equal(1, store.GetSettings()!.Revision);
        Assert.Equal(2, store.ListAudit().Items.Count(entry => entry.Action == "security.ip_location.update"));
    }

    [Fact]
    public async Task IPLocationAuditFailureRollsBackSettings()
    {
        string directory = TemporaryDirectory();
        string password = Password();
        await using var app = await App(directory);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", Assert.Single(login.Headers.GetValues("Set-Cookie")).Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        // 对隔离测试库模拟审计不可写。失败的更改不得污染解析器的当前配置。
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
        { DataSource = Path.Combine(directory, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = """
            CREATE TRIGGER reject_location_audit BEFORE INSERT ON audit WHEN NEW.action='security.ip_location.update'
            BEGIN SELECT RAISE(ABORT, 'test'); END;
            """;
        command.ExecuteNonQuery();

        using var response = await http.PutAsJsonAsync("settings/ip-location", new IPLocationSettings(Enabled: true));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var saved = new VpnStore(directory).GetIPLocationSettings();
        Assert.Equal(new IPLocationSettings(), saved);
        var batch = await Data(await http.PostAsJsonAsync("ip-location/resolve", new { ips = new[] { "8.8.8.8" } }));
        Assert.False(batch.GetProperty("enabled").GetBoolean());
        Assert.Equal("disabled", batch.GetProperty("items")[0].GetProperty("status").GetString());
    }

    private sealed class LocationProvider : HttpMessageHandler
    {
        public int Requests;
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Complete { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Interlocked.Increment(ref Requests);
            Assert.Equal("https://location.example/?ip=8.8.8.8&db=geolite2&format=json", request.RequestUri!.AbsoluteUri);
            Started.TrySetResult();
            await Complete.Task.WaitAsync(token);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""
                {"success":true,"data":{"ip":"8.8.8.8","sources":[{"id":"geolite2","status":"success","fields":{"region":"示例省","city":"示例市"}}]}}
                """, Encoding.UTF8, "application/json") };
        }
    }

    [Fact]
    public async Task IPLocationSettingChangeCancelsPriorRequestAndCachesAnUpstreamFailure()
    {
        const string ip = "8.8.8.8";
        var provider = new ChangingLocationProvider();
        using var adapter = new TongYanIPLocation(new HttpClient(provider));
        using var resolver = new IPLocationResolver(adapter);
        var old = new IPLocationSettings(true, "https", "old.example", 443, "CZ88", 10, 2);
        var replacement = old with { Host = "new.example", Revision = 3 };
        await resolver.StartAsync(CancellationToken.None);
        try
        {
            Assert.Equal("pending", resolver.Resolve([ip], old).Items[0].Status);
            await provider.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("pending", resolver.Resolve([ip], replacement).Items[0].Status);
            await provider.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (resolver.Resolve([ip], replacement).Items[0].Status == "pending")
                await Task.Delay(10, deadline.Token);
            Assert.Equal("failed", resolver.Resolve([ip], replacement).Items[0].Status);
            Assert.Equal(1, provider.NewRequests);
        }
        finally { await resolver.StopAsync(CancellationToken.None); }
    }

    private sealed class ChangingLocationProvider : HttpMessageHandler
    {
        public int NewRequests;
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Cancelled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri!.Host == "old.example")
            {
                Started.SetResult();
                try { await Task.Delay(Timeout.InfiniteTimeSpan, token); }
                finally { Cancelled.TrySetResult(); }
            }
            Interlocked.Increment(ref NewRequests);
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }
    }
}
