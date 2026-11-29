using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tongyan.Vpn.Api.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

// 独立测试宿主共享进程级密码哈希并发上限。各组内仍分别验证并发事务与锁，不让无关用例抢占登录槽。
[Collection("Management auth fixtures")]
public sealed partial class ManagementTests
{
    private const string SyslogPath = "settings/syslog";

    private static async Task<string> SignInSyslogAdministrator(HttpClient client, string password)
    {
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        return identity.GetProperty("csrfToken").GetString()!;
    }

    private static async Task AssertSyslogError(HttpResponseMessage response, HttpStatusCode status, string code)
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            var body = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.False(body.GetProperty("success").GetBoolean());
            Assert.Equal(code, body.GetProperty("code").GetString());
        }
    }

    [Fact]
    public async Task SyslogRoutesRequireAnAdminAndProtectWritesWithCsrf()
    {
        await using var app = await App(TemporaryDirectory());
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        var config = new SyslogSettings(false, "tls", "", 6514, false, 1);
        var probe = new SyslogTestRequest(1);
        var diagnostic = new SyslogUiRequest("settings", "render-failed");
        async Task CheckWrites(HttpStatusCode status, string code)
        {
            await AssertSyslogError(await client.PutAsJsonAsync(SyslogPath, config), status, code);
            await AssertSyslogError(await client.PostAsJsonAsync(SyslogPath + "/test", probe), status, code);
            await AssertSyslogError(await client.PostAsJsonAsync(SyslogPath + "/ui", diagnostic), status, code);
        }

        await AssertSyslogError(await client.GetAsync(SyslogPath), HttpStatusCode.Unauthorized, "AUTH_REQUIRED");
        await AssertSyslogError(await client.GetAsync(SyslogPath + "/status"), HttpStatusCode.Unauthorized, "AUTH_REQUIRED");
        await CheckWrites(HttpStatusCode.Unauthorized, "AUTH_REQUIRED");
        var csrf = await SignInSyslogAdministrator(client, password);
        await CheckWrites(HttpStatusCode.Forbidden, "AUTH_CSRF");
        client.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        client.DefaultRequestHeaders.Add("Origin", "https://other.example.test");
        await CheckWrites(HttpStatusCode.Forbidden, "AUTH_ORIGIN");
    }

    [Fact]
    public async Task SyslogSettingsAndStatusPreserveVpnSettingsAndFenceManualTests()
    {
        var directory = TemporaryDirectory();
        await using var app = await App(directory);
        // 在目标仍然禁用时等待本实例的网络发送器完全停止。后续只检查入队和接口合同。
        var worker = app.Services.GetServices<IHostedService>().OfType<SyslogWorker>().Single();
        await worker.StopAsync(CancellationToken.None);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        client.DefaultRequestHeaders.Add("X-CSRF-Token", await SignInSyslogAdministrator(client, password));

        var originalVpn = await Data(await client.GetAsync("settings"));
        var defaults = await Data(await client.GetAsync(SyslogPath));
        Assert.False(defaults.GetProperty("enabled").GetBoolean());
        Assert.False(defaults.GetProperty("ignoreSslErrors").GetBoolean());
        Assert.Equal("tls", defaults.GetProperty("protocol").GetString());
        Assert.Equal(6514, defaults.GetProperty("port").GetInt32());
        Assert.StartsWith("tongyan-vpn-", defaults.GetProperty("hostname").GetString());
        var revision = defaults.GetProperty("revision").GetInt32();
        var initialStatus = await Data(await client.GetAsync(SyslogPath + "/status"));
        Assert.Equal("disabled", initialStatus.GetProperty("state").GetString());
        Assert.Equal(0, initialStatus.GetProperty("pending").GetInt64());
        Assert.Equal(8, initialStatus.GetProperty("droppedBySeverity").GetArrayLength());
        await AssertSyslogError(await client.PostAsJsonAsync(SyslogPath + "/test", new SyslogTestRequest(revision)),
            HttpStatusCode.Conflict, "SYSLOG_DISABLED");

        var target = new SyslogSettings(true, "tls", "127.0.0.1", 16514, true, revision);
        var enabled = await Data(await client.PutAsJsonAsync(SyslogPath, target));
        Assert.True(enabled.GetProperty("ignoreSslErrors").GetBoolean());
        Assert.Equal(revision + 1, enabled.GetProperty("revision").GetInt32());
        await AssertSyslogError(await client.PutAsJsonAsync(SyslogPath, target), HttpStatusCode.Conflict, "STATE_CONFLICT");
        await AssertSyslogError(await client.PostAsJsonAsync(SyslogPath + "/test", new SyslogTestRequest(revision)),
            HttpStatusCode.Conflict, "STATE_CONFLICT");
        var pending = await Data(await client.GetAsync(SyslogPath + "/status"));
        // 配置保存不等待日志落盘。等待该次真实入队结果，发送 worker 仍处于停止状态。
        using var captured = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (pending.GetProperty("pending").GetInt64() == 0)
        {
            await Task.Delay(25, captured.Token);
            pending = await Data(await client.GetAsync(SyslogPath + "/status", captured.Token));
        }
        Assert.Equal("idle", pending.GetProperty("state").GetString());
        Assert.True(pending.GetProperty("pending").GetInt64() > 0);
        Assert.Equal(JsonValueKind.Null, pending.GetProperty("lastStage").ValueKind);

        // Syslog 与 VPN 设置分别使用各自的修订号，两个方向的保存都不得覆盖另一方。
        var vpn = await Data(await client.GetAsync("settings"));
        Assert.True(JsonElement.DeepEquals(originalVpn, vpn));
        await Data(await client.PutAsJsonAsync("settings", new SettingsRequest("新服务标题", 2443, vpn.GetProperty("revision").GetInt32())));
        Assert.True(JsonElement.DeepEquals(enabled, await Data(await client.GetAsync(SyslogPath))));
        var tcp = await Data(await client.PutAsJsonAsync(SyslogPath, target with { Protocol = "tcp", Revision = revision + 1 }));
        Assert.False(tcp.GetProperty("ignoreSslErrors").GetBoolean());
        var listener = await Data(await client.GetAsync("settings/vpn-listener"));
        Assert.Equal(2443, listener.GetProperty("configuredPort").GetInt32());
        var actions = new VpnStore(directory).ListAudit().Items.Select(row => row.Action).ToArray();
        Assert.Contains("syslog.enabled", actions);
        Assert.Contains("syslog.tls.unverified", actions);
        Assert.DoesNotContain("syslog.test.request", actions);
        Assert.DoesNotContain("vpn.listener.request", actions);
    }

    [Fact]
    public async Task SyslogUiDiagnosticsAcceptOnlyKnownCodesAndLimitDuplicates()
    {
        var received = Channel.CreateUnbounded<SyslogActivity>();
        await using var buffer = new BufferedSyslogActivities(activity =>
        {
            if (activity.AppName == "vpn-ui") received.Writer.TryWrite(activity);
        });
        await using var app = await App(TemporaryDirectory(), builder => builder.Host.ConfigureContainer<IServiceCollection>(
            (_, services) => services.AddSingleton(buffer)));
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        client.DefaultRequestHeaders.Add("X-CSRF-Token", await SignInSyslogAdministrator(client, password));
        const string route = SyslogPath + "/ui";

        async Task CheckDiagnostic(SyslogUiRequest input, int severity)
        {
            Assert.True((await Data(await client.PostAsJsonAsync(route, input))).GetBoolean(), input.PageCode);
            var activity = await received.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("ui." + input.ErrorCode, activity.EventCode);
            Assert.Equal(severity, activity.Severity);
            Assert.Equal(2, activity.Fields!.Count);
            Assert.Equal(input.PageCode, activity.Fields["pageCode"]);
            Assert.Equal(input.ErrorCode, activity.Fields["errorCode"]);
        }

        var render = new SyslogUiRequest("settings", "render-failed");
        await AssertSyslogError(await client.PostAsJsonAsync(route, render with { PageCode = "/settings?extra=1" }),
            HttpStatusCode.BadRequest, "VALIDATION_FAILED");
        await AssertSyslogError(await client.PostAsJsonAsync(route, render with { ErrorCode = "unknown" }),
            HttpStatusCode.BadRequest, "VALIDATION_FAILED");
        await CheckDiagnostic(render, 3);
        await AssertSyslogError(await client.PostAsJsonAsync(route, render), HttpStatusCode.TooManyRequests, "SYSLOG_BUSY");
        await CheckDiagnostic(render with { ErrorCode = "ui-recoverable" }, 4);
        foreach (var page in new[] { "overview", "sessions", "session-history", "users", "groups", "traffic",
            "audit", "client-downloads", "settings-backups", "notifications", "help", "security-login-failures" })
        {
            await CheckDiagnostic(render with { PageCode = page }, 3);
        }
        await AssertSyslogError(await client.PostAsJsonAsync(route, render with { PageCode = "/settings/backups" }),
            HttpStatusCode.BadRequest, "VALIDATION_FAILED");
    }
}
