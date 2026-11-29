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
    public async Task TunNameRequiresAdministratorConfirmationAndValidIdentity()
    {
        const string route = "settings/tun-name";
        string directory = TemporaryDirectory(), password = Password();
        var apply = new TunNameRequest("vpn-new", 3, "vpn0", true, Guid.NewGuid().ToString("N"));
        await using var app = await App(directory);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(route)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PutAsJsonAsync(route, apply)).StatusCode);
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PutAsJsonAsync(route, apply)).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        foreach (var invalid in new[]
        {
            apply with { Confirmed = false }, apply with { InterfaceIndex = 0 }, apply with { Revision = "stale" },
            apply with { ExpectedName = "../vpn0" }, apply with { Name = "vpn0" }, apply with { Name = "-vpn" },
            apply with { Name = "vpn0\n" }, apply with { Name = "测试接口" }, apply with { Name = "vpn-123456789012" }
        })
            await AssertFault(await client.PutAsJsonAsync(route, invalid), HttpStatusCode.BadRequest, "VALIDATION_FAILED");

        var store = new VpnStore(directory);
        Assert.DoesNotContain(store.ListAudit().Items, row => row.Action == "vpn.tun.name.request");
        await AssertFault(await client.GetAsync(route), HttpStatusCode.ServiceUnavailable, "TUN_RENAME_UNAVAILABLE");
        await AssertFault(await client.PutAsJsonAsync(route, apply), HttpStatusCode.ServiceUnavailable, "TUN_RENAME_UNAVAILABLE");
        var actions = store.ListAudit().Items.Select(row => row.Action);
        Assert.Contains("vpn.tun.name.request", actions);
        Assert.Contains("vpn.tun.name.unconfirmed", actions);
        Assert.DoesNotContain("vpn.tun.name.applied", actions);
    }

    [Fact]
    public async Task TunNameUsesDaemonReadbackAndPreservesConflictAndFailureCodes()
    {
        const string route = "settings/tun-name";
        string directory = Directory.CreateTempSubdirectory("vn-").FullName, password = Password();
        var before = new TunNameStatus("vpn0", 3, true, Guid.NewGuid().ToString("N"));
        var apply = new TunNameRequest("vpn-new", before.InterfaceIndex, before.Name, true, before.Revision);
        var after = before with { Name = apply.Name, Revision = Guid.NewGuid().ToString("N") };
        await using var app = await App(directory);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        // 通过本机 Unix socket 模拟数据面，测试管理面合同且不操作任何网络设备。
        var store = new VpnStore(directory);
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "daemon.sock")));
        socket.Listen(4);
        async Task<HttpResponseMessage> WithReply(string command, string code, TunNameStatus? status = null)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            bool write = command == "tun.name.apply";
            var pending = write ? client.PutAsJsonAsync(route, apply, deadline.Token) : client.GetAsync(route, deadline.Token);
            using var peer = await socket.AcceptAsync(deadline.Token);
            using var stream = new NetworkStream(peer);
            using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
            var request = JsonSerializer.Deserialize<TunnelIpcRequest>((await reader.ReadLineAsync(deadline.Token))!, JsonSerializerOptions.Web)!;
            Assert.Equal(command, request.Command);
            if (write)
            {
                Assert.Equal(apply, request.TunName);
                Assert.Equal("operator", request.Actor);
                Assert.Contains(store.ListAudit().Items,
                    row => row.Action == "vpn.tun.name.request" && row.Target.Contains(request.RequestId));
            }
            else Assert.Null(request.TunName);
            var reply = new TunnelIpcResponse(request.RequestId, code == "OK", code, TunName: status);
            await stream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply, JsonSerializerOptions.Web) + "\n"), deadline.Token);
            return await pending;
        }

        await AssertFault(await WithReply("tun.name.status", "INVALID_REQUEST"), HttpStatusCode.ServiceUnavailable, "TUN_RENAME_UNAVAILABLE");
        var state = await Data(await WithReply("tun.name.status", "OK", before));
        Assert.Equal(before, state.Deserialize<TunNameStatus>(JsonSerializerOptions.Web));

        foreach (string code in new[] { "TUN_NAME_IN_USE", "TUN_STATE_CONFLICT", "TUN_NAME_LOCKED", "TUN_ROUTE_UNSAFE", "TUN_BUSY" })
            await AssertFault(await WithReply("tun.name.apply", code), HttpStatusCode.Conflict, code);
        foreach (string code in new[] { "TUN_RENAME_UNAVAILABLE", "TUN_RENAME_FAILED", "TUN_ROLLBACK_FAILED" })
            await AssertFault(await WithReply("tun.name.apply", code), HttpStatusCode.ServiceUnavailable, code);
        await AssertFault(await WithReply("tun.name.apply", "OK", before), HttpStatusCode.ServiceUnavailable, "TUN_RENAME_UNAVAILABLE");
        await AssertFault(await WithReply("tun.name.apply", "OK", after with { InterfaceIndex = 4 }),
            HttpStatusCode.ServiceUnavailable, "TUN_RENAME_UNAVAILABLE");
        var actions = store.ListAudit().Items.Select(row => row.Action);
        Assert.Contains("vpn.tun.name.failed", actions);
        Assert.Contains("vpn.tun.name.unconfirmed", actions);
        Assert.DoesNotContain("vpn.tun.name.applied", actions);

        var confirmed = await Data(await WithReply("tun.name.apply", "OK", after));
        Assert.Equal(after, confirmed.Deserialize<TunNameStatus>(JsonSerializerOptions.Web));
        Assert.Single(store.ListAudit().Items, row => row.Action == "vpn.tun.name.applied");
    }

    private static async Task AssertFault(HttpResponseMessage response, HttpStatusCode status, string code)
    {
        using (response)
        {
            Assert.Equal(status, response.StatusCode);
            Assert.Equal(code, (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        }
    }
}
