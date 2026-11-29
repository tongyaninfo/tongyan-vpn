using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Theory]
    [InlineData("192.0.2.1", "192.0.2.1")]
    [InlineData("::ffff:192.0.2.1", "192.0.2.1")]
    [InlineData("0:0:0:0:0:ffff:c000:201", "192.0.2.1")]
    [InlineData(" 2001:0DB8::2 ", "2001:db8::2")]
    [InlineData("::1", "::1")]
    [InlineData("127.1", null)]
    [InlineData("192.000.2.1", null)]
    [InlineData("192.0.2.1\0", null)]
    [InlineData("192.0.2.1:443", null)]
    [InlineData("[::1]:443", null)]
    [InlineData("192.0.2.0/24", null)]
    [InlineData("::ffff:127.1", null)]
    [InlineData("fe80::1%en0", null)]
    [InlineData("2001:db8::a\0", null)]
    [InlineData("2001:db8::/64", null)]
    public void SecurityFilterRequiresCompleteIpAddresses(string input, string? expected)
    {
        bool valid = SecurityIpAddress.TryNormalize(input, out var address);
        Assert.Equal(expected != null, valid);
        if (valid) Assert.Equal(expected, address);
    }

    [Fact]
    public async Task SecurityRoutesRequireAdminAndCsrfAndKeepSavedAndAppliedVersionsSeparate()
    {
        string directory = TemporaryDirectory();
        try { await VerifySecurityRoutesAsync(directory); }
        finally { Directory.Delete(directory, recursive: true); }
    }

    private static async Task VerifySecurityRoutesAsync(string directory)
    {
        await using var app = await App(directory);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string password = Password();
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));

        const string rule = "security/rule", status = "security/status", events = "security/events", bans = "security/blacklist";
        foreach (var route in new[] { rule, status, events, bans })
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(route)).StatusCode);
        string Release(string id) => $"{bans}/{id}/release";
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await http.PostAsJsonAsync(Release("1"), new SecurityReleaseRequest(true))).StatusCode);

        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var admin = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        var initial = (await Data(await http.GetAsync(rule))).Deserialize<SecurityRule>(JsonSerializerOptions.Web)!;
        Assert.Equal(120, initial.WindowSeconds);
        Assert.Equal(5, initial.Threshold);
        var update = initial with { Threshold = 3, WindowSeconds = 60 };
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsJsonAsync(rule, update)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await http.PostAsJsonAsync(Release("1"), new SecurityReleaseRequest(true))).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());

        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(rule, update with { Threshold = 0 })).StatusCode);
        var saved = (await Data(await http.PutAsJsonAsync(rule, update))).Deserialize<SecurityRule>(JsonSerializerOptions.Web)!;
        Assert.Equal(initial.Revision + 1, saved.Revision);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(rule, update)).StatusCode);
        var offline = (await Data(await http.GetAsync(status))).Deserialize<SecurityStatus>(JsonSerializerOptions.Web)!;
        Assert.False(offline.Available);
        Assert.Equal(saved.Revision, offline.SavedRuleRevision);
        Assert.Null(offline.AppliedRuleRevision);
        Assert.Null(offline.QueueDepth);

        var store = app.Services.GetRequiredService<VpnStore>();
        var now = DateTimeOffset.UtcNow;
        // 合成请求目标验证原样展示。请求头、Cookie、表单正文没有对应存储字段。
        const string target = "/probe%20here?token=synthetic%2Fsample#received-fragment";
        SecurityEventInput Sample(string ip, int seconds) => new(new(store.NewSecurityEventId(), now.AddSeconds(seconds), ip,
            "vpn-http", SecurityReasons.UnsupportedRequest, target, true), saved.Revision, null);
        var older = Sample("2001:db8::a", -3);
        var middle = Sample("2001:db8::a", -2);
        var latest = Sample("2001:db8::a", -1);
        store.WriteSecurityEvents([older, middle, latest, Sample("192.0.2.17", 0)], now);
        var page = await Data(await http.GetAsync(events + "?ip=2001%3A0db8%3A%3Aa&page=2&pageSize=1"));
        Assert.Equal(3, page.GetProperty("total").GetInt32());
        var item = Assert.Single(page.GetProperty("items").EnumerateArray());
        Assert.Equal(middle.Event.Id, item.GetProperty("id").GetString());
        Assert.Equal(target, item.GetProperty("requestTarget").GetString());
        Assert.Equal(1, (await Data(await http.GetAsync(events + "?ip=%3A%3Affff%3A192.0.2.17"))).GetProperty("total").GetInt32());
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync(events + "?ip=192.0.2.0%2F24")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync(bans + "?pageSize=0")).StatusCode);
        var ban = Assert.Single((await Data(await http.GetAsync(bans + "?ip=2001%3Adb8%3A%3Aa"))).GetProperty("items").EnumerateArray());
        string banId = ban.GetProperty("id").GetString()!;
        Assert.Equal(3, ban.GetProperty("triggerCount").GetInt32());
        Assert.Equal(latest.Event.Id, ban.GetProperty("triggerEventId").GetString());

        Assert.Equal(HttpStatusCode.BadRequest, (await http.PostAsJsonAsync(Release(banId), new SecurityReleaseRequest(false))).StatusCode);
        var released = await Data(await http.PostAsJsonAsync(Release(banId), new SecurityReleaseRequest(true)));
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync(Release(banId), new SecurityReleaseRequest(true))).StatusCode);
        Assert.Equal(0, (await Data(await http.GetAsync(bans))).GetProperty("total").GetInt32());
        Assert.Contains(store.ListAudit().Items, row => row.Action == "security.rule.update" && row.Actor == "operator");
        Assert.Contains(store.ListAudit().Items, row => row.Action == "security.ban.release" && row.Actor == "operator" && row.Target.Contains(banId));

        // 人为让数据面落后一版，确认管理 API 同时呈现真实已保存值和 IPC 回报。
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "daemon.sock")));
        socket.Listen(1);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var pending = http.GetAsync(status, deadline.Token);
        using var peer = await socket.AcceptAsync(deadline.Token);
        using var stream = new NetworkStream(peer);
        using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
        var request = JsonSerializer.Deserialize<TunnelIpcRequest>((await reader.ReadLineAsync(deadline.Token))!, JsonSerializerOptions.Web)!;
        Assert.Equal("security.status", request.Command);
        long releasedGeneration = released.GetProperty("banGeneration").GetInt64();
        var reply = new TunnelIpcResponse(request.RequestId, true, "OK", Security: new(initial.Revision,
            releasedGeneration - 1, 4, 2, 1, now));
        var wire = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply, JsonSerializerOptions.Web) + "\n");
        await stream.WriteAsync(wire, deadline.Token);
        var live = (await Data(await pending)).Deserialize<SecurityStatus>(JsonSerializerOptions.Web)!;
        Assert.True(live.Available);
        Assert.Equal(saved.Revision, live.SavedRuleRevision);
        Assert.Equal(initial.Revision, live.AppliedRuleRevision);
        Assert.Equal(releasedGeneration, live.SavedBanGeneration);
        Assert.Equal(releasedGeneration - 1, live.AppliedBanGeneration);
        Assert.Equal(4, live.QueueDepth);
        Assert.Equal(2, live.WriteFailures);
        Assert.Equal(1, live.DroppedEvents);
        Assert.Equal(now, live.LastSuccessAt);
    }
}
