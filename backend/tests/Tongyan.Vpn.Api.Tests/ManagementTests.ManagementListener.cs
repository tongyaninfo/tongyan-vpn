using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task SetupRejectsManagementPortConflictsBeforeInitializingAndAcceptsLegacyPayload()
    {
        string directory = TemporaryDirectory(), password = Password();
        await using var app = await App(directory, b => b.Configuration["Vpn:McpHttpPort"] = "39443");
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var store = new VpnStore(directory);
        var input = Setup(password);

        // 配置冲突必须在探测本机端口和写入首位管理员之前拒绝。
        foreach (int port in new[] { input.VpnPort, 39443, 0, 65536 })
        {
            using var rejected = await client.PostAsJsonAsync("setup", input with { ManagementPort = port });
            Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
            Assert.False(store.IsInitialized());
            Assert.Null(store.ReadManagementPort());
        }

        var status = await Data(await client.GetAsync("setup/status"));
        Assert.False(status.GetProperty("initialized").GetBoolean());
        Assert.Equal(8443, status.GetProperty("managementPort").GetInt32());
        using var setup = await client.PostAsJsonAsync("setup", new { title = "VPN", username = "operator", password });
        Assert.Equal(HttpStatusCode.Created, setup.StatusCode);
        var legacy = await Data(setup);
        Assert.Equal(443, legacy.GetProperty("vpnPort").GetInt32());
        Assert.Equal(8443, legacy.GetProperty("managementPort").GetInt32());
        Assert.True(store.IsInitialized());
    }

    [Fact]
    public async Task ManagementListenerLoadsSavedPortAndChecksAuthenticationRevisionAndConflicts()
    {
        string directory = TemporaryDirectory(), password = Password();
        var store = new VpnStore(directory);
        store.Migrate();
        store.Setup(Setup(password));
        // 模拟已保存后重新启动。在 TestServer 中读取实例配置，无需绑定 TCP 端口。
        var persisted = new ManagementPortState(24443, 7);
        store.WriteManagementPort(persisted);
        await using var app = await App(directory, b =>
        {
            b.Configuration["Vpn:ManagementPort"] = "18443";
            b.Configuration["Vpn:McpHttpPort"] = "39443";
        });
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        const string listener = "settings/management-listener";
        var noChange = new ManagementListenerRequest(persisted.Port, persisted.Revision, true);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(listener)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PutAsJsonAsync(listener, noChange)).StatusCode);
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync(listener, noChange)).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        var expected = new ManagementListenerStatus(persisted.Port, persisted.Port, persisted.Revision);
        Assert.Equal(expected, (await Data(await client.GetAsync(listener))).Deserialize<ManagementListenerStatus>(JsonSerializerOptions.Web));
        Assert.Equal(HttpStatusCode.Conflict, (await client.PutAsJsonAsync(listener, noChange with { Revision = 6 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync(listener, noChange with { Port = 25443, Confirmed = false })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync(listener, noChange with { Port = 1443 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync(listener, noChange with { Port = 39443 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync("settings", new SettingsRequest("VPN", persisted.Port, 1))).StatusCode);
        Assert.Equal(expected, (await Data(await client.PutAsJsonAsync(listener, noChange))).Deserialize<ManagementListenerStatus>(JsonSerializerOptions.Web));
        Assert.Equal(persisted, store.ReadManagementPort());
    }
}
