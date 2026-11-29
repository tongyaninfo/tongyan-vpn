using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task VpnPortDefaultsTo443AndCanBeSavedWhileDaemonIsOffline()
    {
        string path = TemporaryDirectory(), password = Password();
        await using var app = await App(path);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("setup", Setup(password) with { VpnPort = 0 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("setup", Setup(password) with { VpnPort = 8443 })).StatusCode);
        var setup = await Data(await client.PostAsJsonAsync("setup", new { title = "VPN", username = "operator", password }));
        Assert.Equal(443, setup.GetProperty("vpnPort").GetInt32());
        var certificate = setup.GetProperty("certificateInfo");
        Assert.Equal("localhost", certificate.GetProperty("subject").GetProperty("commonName")[0].GetString());
        Assert.Empty(certificate.GetProperty("subject").GetProperty("organization").EnumerateArray());
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("settings/vpn-listener")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("settings/managed-network")).StatusCode);
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync("settings/vpn-listener/apply", new ApplyVpnListenerRequest(1))).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsJsonAsync("settings", new SettingsRequest("VPN", 8443, 1))).StatusCode);
        var saved = await Data(await client.PutAsJsonAsync("settings", new SettingsRequest("VPN", 9443, 1)));
        Assert.Equal(2, saved.GetProperty("revision").GetInt32());
        Assert.Equal(certificate.GetRawText(), saved.GetProperty("certificateInfo").GetRawText());
        var status = await Data(await client.GetAsync("settings/vpn-listener"));
        Assert.Equal("unavailable", status.GetProperty("state").GetString());
        Assert.Equal(8443, status.GetProperty("managementPort").GetInt32());
        Assert.Equal(9443, status.GetProperty("configuredPort").GetInt32());
        Assert.Equal(JsonValueKind.Null, status.GetProperty("listeningPort").ValueKind);
        using var unavailableNetwork = await client.GetAsync("settings/managed-network");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailableNetwork.StatusCode);
        Assert.Equal("TUNNEL_UNAVAILABLE", (await unavailableNetwork.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("settings/vpn-listener/apply", new ApplyVpnListenerRequest(1))).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.PostAsJsonAsync("settings/vpn-listener/apply", new ApplyVpnListenerRequest(2))).StatusCode);
        var actions = new VpnStore(path).ListAudit().Items.Select(row => row.Action);
        Assert.Contains("vpn.listener.request", actions);
        Assert.Contains("vpn.listener.unconfirmed", actions);
        Assert.DoesNotContain("vpn.listener.applied", actions);
    }

    [Fact]
    public async Task ListenerApplicationReportsOnlyDaemonConfirmedPortsAndRechecksRevision()
    {
        // 使用本机 Unix 套接字提供可控应答，测试管理 API 不绑定任何 TCP 或 VPN 端口。
        string directory = Directory.CreateTempSubdirectory("vl-").FullName, password = Password();
        await using var app = await App(directory, b => b.Configuration["Vpn:ManagementPort"] = "18443");
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        await Data(await client.PutAsJsonAsync("settings", new SettingsRequest("VPN", 2443, 1)));

        var store = new VpnStore(directory);
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "daemon.sock")));
        socket.Listen(4);
        Task<HttpResponseMessage> Apply() => client.PostAsJsonAsync("settings/vpn-listener/apply", new ApplyVpnListenerRequest(2));
        async Task<HttpResponseMessage> WithReply(Func<Task<HttpResponseMessage>> call, string command, string code,
            int? port = null, Action? concurrent = null, ManagedNetworkStatus? network = null)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var pending = call();
            using var peer = await socket.AcceptAsync(deadline.Token);
            using var stream = new NetworkStream(peer);
            using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
            var request = JsonSerializer.Deserialize<TunnelIpcRequest>((await reader.ReadLineAsync(deadline.Token))!, JsonSerializerOptions.Web)!;
            Assert.Equal(command, request.Command);
            if (command == "listener.apply")
            {
                Assert.Equal(2, request.Revision);
                Assert.Equal("operator", request.Actor);
                Assert.Contains(store.ListAudit().Items, a => a.Action == "vpn.listener.request" && a.Target.Contains(request.RequestId));
            }
            concurrent?.Invoke();
            var reply = new TunnelIpcResponse(request.RequestId, code == "OK", code, ListeningPort: port, ManagedNetwork: network);
            await stream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply, JsonSerializerOptions.Web) + "\n"), deadline.Token);
            return await pending.WaitAsync(deadline.Token);
        }

        Task<HttpResponseMessage> Network() => client.GetAsync("settings/managed-network");
        // 滚动升级时旧进程可能不认识命令，或返回没有托管网络状态的通用成功应答。
        foreach (var code in new[] { "UNKNOWN_COMMAND", "OK" })
        {
            using var oldDaemon = await WithReply(Network, "network.status", code);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, oldDaemon.StatusCode);
        }
        var network = new ManagedNetworkStatus("managed", "failed", "vpn0", "eth0", "network-route-conflict", 5, 2, DateTimeOffset.UnixEpoch);
        var actual = await Data(await WithReply(Network, "network.status", "OK", network: network));
        Assert.Equal(network, actual.Deserialize<ManagedNetworkStatus>(JsonSerializerOptions.Web));
        // 新版数据面由主机路由按目的地决定出口，null 是已应用的有效结果。
        var routed = network with { State = "applied", Egress = null, Reason = null };
        var routedData = await Data(await WithReply(Network, "network.status", "OK", network: routed));
        Assert.Equal(JsonValueKind.Null, routedData.GetProperty("egress").ValueKind);
        Assert.Equal(routed, routedData.Deserialize<ManagedNetworkStatus>(JsonSerializerOptions.Web));

        var before = await Data(await WithReply(() => client.GetAsync("settings/vpn-listener"), "listener.status", "OK", 1443));
        Assert.Equal("pending", before.GetProperty("state").GetString());
        Assert.Equal(18443, before.GetProperty("managementPort").GetInt32());
        Assert.Equal(1443, before.GetProperty("listeningPort").GetInt32());
        using var busy = await WithReply(Apply, "listener.apply", "LISTENER_PORT_IN_USE", 1443);
        Assert.Equal(HttpStatusCode.Conflict, busy.StatusCode);
        Assert.Equal("LISTENER_PORT_IN_USE", (await busy.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        using var wrongAck = await WithReply(Apply, "listener.apply", "OK", 1443);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, wrongAck.StatusCode);
        Assert.DoesNotContain(store.ListAudit().Items, a => a.Action == "vpn.listener.applied");
        var applied = await Data(await WithReply(Apply, "listener.apply", "OK", 2443));
        Assert.Equal("active", applied.GetProperty("state").GetString());
        Assert.Equal(2443, applied.GetProperty("listeningPort").GetInt32());
        using var changed = await WithReply(Apply, "listener.apply", "OK", 2443, () =>
            store.UpdateSettings(new SettingsRequest("VPN", 3443, 2), "operator"));
        Assert.Equal(HttpStatusCode.Conflict, changed.StatusCode);
        Assert.Equal(3443, store.GetSettings()!.VpnPort);
        Assert.Equal(2, store.ListAudit().Items.Count(a => a.Action == "vpn.listener.applied"));
    }
}
