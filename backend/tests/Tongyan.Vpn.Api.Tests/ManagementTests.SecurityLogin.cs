using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task SecurityLoginRuleRequiresAdminAndCsrfAndAuditsOnlyChanges()
    {
        const string rule = "security/login-rule";
        string password = Password();
        await using var app = await App(TemporaryDirectory());
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));

        var update = new SecurityLoginRule(6, 20, 1);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(rule)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("security/login-failures")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.PutAsJsonAsync(rule, update)).StatusCode);

        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        var initial = (await Data(await http.GetAsync(rule))).Deserialize<SecurityLoginRule>(JsonSerializerOptions.Web)!;
        Assert.Equal(8, initial.AccountThreshold);
        Assert.Equal(40, initial.SourceThreshold);
        update = update with { Revision = initial.Revision };
        using var withoutCsrf = await http.PutAsJsonAsync(rule, update);
        Assert.Equal(HttpStatusCode.Forbidden, withoutCsrf.StatusCode);
        Assert.Equal("AUTH_CSRF", (await withoutCsrf.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        http.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(rule, update with { AccountThreshold = 0 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(rule, update with { SourceThreshold = 1001 })).StatusCode);
        var saved = (await Data(await http.PutAsJsonAsync(rule, update))).Deserialize<SecurityLoginRule>(JsonSerializerOptions.Web)!;
        Assert.Equal(update with { Revision = initial.Revision + 1 }, saved);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(rule, update)).StatusCode);
        var unchanged = (await Data(await http.PutAsJsonAsync(rule, saved))).Deserialize<SecurityLoginRule>(JsonSerializerOptions.Web);
        Assert.Equal(saved, unchanged);

        var audit = app.Services.GetRequiredService<VpnStore>().ListAudit().Items;
        Assert.Equal("operator", Assert.Single(audit, item => item.Action == "security.login_rule.update").Actor);
    }

    [Fact]
    public async Task SecurityLoginFailuresExposeFilteredAttemptAndLockDataWithoutPassword()
    {
        const string route = "security/login-failures";
        const string username = "login-probe-user";
        string password = Password(), failedPassword = Password();
        await using var app = await App(TemporaryDirectory());
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        var rule = (await Data(await http.GetAsync("security/login-rule"))).Deserialize<SecurityLoginRule>(JsonSerializerOptions.Web)!;
        await Data(await http.PutAsJsonAsync("security/login-rule", rule with { AccountThreshold = 2, SourceThreshold = 2 }));

        // TestServer 只模拟连接对端；后台认证仍走完整的 HTTP 与存储路径。
        using var source = new HttpClient(app.GetTestServer().CreateHandler(ctx =>
            ctx.Connection.RemoteIpAddress = IPAddress.Parse("::ffff:192.0.2.17"))) { BaseAddress = http.BaseAddress };
        source.DefaultRequestHeaders.Add("X-Forwarded-For", "198.51.100.44");
        var attempt = new LoginRequest(username, failedPassword);
        var start = DateTimeOffset.UtcNow.AddSeconds(-1);
        Assert.Equal(HttpStatusCode.Unauthorized, (await source.PostAsJsonAsync("auth/login", attempt)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await source.PostAsJsonAsync("auth/login", attempt)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await source.PostAsJsonAsync("auth/login", attempt)).StatusCode);

        // VPN 认证与后台共用失败记录。正确口令但没有可用成员组的失败保留独立原因。
        var store = app.Services.GetRequiredService<VpnStore>();
        Assert.Null(store.AuthenticateVpn("operator", password, "missing-group", "2001:db8::5"));
        var end = DateTimeOffset.UtcNow.AddSeconds(1);

        var all = await Data(await http.GetAsync(route));
        Assert.Equal(3, all.GetProperty("total").GetInt32());
        Assert.Equal(1, all.GetProperty("page").GetInt32());
        Assert.Equal(50, all.GetProperty("pageSize").GetInt32());
        Assert.DoesNotContain(failedPassword, all.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain(password, all.GetRawText(), StringComparison.Ordinal);
        Assert.All(all.GetProperty("items").EnumerateArray(), item => Assert.False(item.TryGetProperty("password", out _)));

        string startText = Uri.EscapeDataString(start.ToOffset(TimeSpan.FromHours(8)).ToString("O"));
        string endText = Uri.EscapeDataString(end.ToString("O"));
        string filtered = $"{route}?username=LOGIN-PROBE&ip=%3A%3Affff%3A192.0.2.17&entry=admin&from={startText}&to={endText}&pageSize=1";
        var page = await Data(await http.GetAsync(filtered));
        Assert.Equal(2, page.GetProperty("total").GetInt32());
        var trigger = Assert.Single(page.GetProperty("items").EnumerateArray());
        Assert.Equal(username, trigger.GetProperty("username").GetString());
        Assert.Equal("192.0.2.17", trigger.GetProperty("sourceIp").GetString());
        Assert.Equal("admin", trigger.GetProperty("entry").GetString());
        Assert.Equal("invalid_credentials", trigger.GetProperty("reasonCode").GetString());
        var occurredAt = trigger.GetProperty("occurredAt").GetDateTimeOffset();
        Assert.True(trigger.GetProperty("accountLockedUntil").GetDateTimeOffset() > occurredAt);
        Assert.True(trigger.GetProperty("sourceLockedUntil").GetDateTimeOffset() > occurredAt);
        var previous = Assert.Single((await Data(await http.GetAsync(filtered + "&page=2"))).GetProperty("items").EnumerateArray());
        Assert.NotEqual(trigger.GetProperty("id").GetString(), previous.GetProperty("id").GetString());
        Assert.Equal(JsonValueKind.Null, previous.GetProperty("accountLockedUntil").ValueKind);
        Assert.Equal(JsonValueKind.Null, previous.GetProperty("sourceLockedUntil").ValueKind);

        var vpn = Assert.Single((await Data(await http.GetAsync(route + "?entry=vpn"))).GetProperty("items").EnumerateArray());
        Assert.Equal("access_denied", vpn.GetProperty("reasonCode").GetString());
        Assert.Equal("2001:db8::5", vpn.GetProperty("sourceIp").GetString());
        string vpnTime = Uri.EscapeDataString(vpn.GetProperty("occurredAt").GetDateTimeOffset().ToString("O"));
        Assert.Equal(1, (await Data(await http.GetAsync(route + $"?entry=vpn&from={vpnTime}"))).GetProperty("total").GetInt32());
        Assert.Equal(0, (await Data(await http.GetAsync(route + $"?entry=vpn&to={vpnTime}"))).GetProperty("total").GetInt32());
        foreach (string invalid in new[] { "?from=2026-01-01T00:00:00", $"?from={endText}&to={startText}",
            "?entry=mcp", "?ip=192.0.2.0%2F24", "?pageSize=0" })
            Assert.Equal(HttpStatusCode.BadRequest, (await http.GetAsync(route + invalid)).StatusCode);
    }
}
