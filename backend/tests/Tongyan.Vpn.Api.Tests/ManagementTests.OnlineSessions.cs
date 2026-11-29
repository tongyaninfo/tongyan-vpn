using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RecentSendSummariesRequireAdminAndDistinguishUnavailableDaemon(bool supported)
    {
        string directory = Directory.CreateTempSubdirectory("vpn-send-summary-").FullName;
        await using var app = await App(directory);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        const string route = "sessions/recent-send-diagnostics";
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, (await client.GetAsync(route)).StatusCode);
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "daemon.sock")));
        socket.Listen(1);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var pending = client.GetAsync(route, deadline.Token);
        using var peer = await socket.AcceptAsync(deadline.Token);
        using var stream = new NetworkStream(peer);
        using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
        var request = JsonSerializer.Deserialize<TunnelIpcRequest>((await reader.ReadLineAsync(deadline.Token))!, JsonSerializerOptions.Web)!;
        Assert.Equal("sessions.recent-send-diagnostics", request.Command);
        var summary = new RecentSessionSendDiagnostics("7", DateTimeOffset.UnixEpoch, 12, 34,
            new(0, 4, 0, 42, 0.01, 0.02) { TunQueueWaitCount = 2, TunQueueWaitTotalMs = 0.5 });
        var reply = new TunnelIpcResponse(request.RequestId, supported, supported ? "OK" : "INVALID_REQUEST",
            RecentSendDiagnostics: supported ? [summary] : null);
        await stream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply, JsonSerializerOptions.Web) + "\n"), deadline.Token);
        using var result = await pending;
        if (!supported)
        {
            Assert.Equal(System.Net.HttpStatusCode.ServiceUnavailable, result.StatusCode);
            return;
        }
        var item = Assert.Single((await Data(result)).GetProperty("items").EnumerateArray());
        Assert.Equal("7", item.GetProperty("sessionId").GetString());
        Assert.Equal(34, item.GetProperty("bytesSent").GetInt64());
        Assert.Equal(2, item.GetProperty("sendDiagnostics").GetProperty("tunQueueWaitCount").GetInt64());
        Assert.Equal(0.5, item.GetProperty("sendDiagnostics").GetProperty("tunQueueWaitTotalMs").GetDouble());
        Assert.False(item.TryGetProperty("remoteAddress", out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlineSessionSecondPageWorksAcrossDaemonUpgrade(bool pagedDaemon)
    {
        string directory = Directory.CreateTempSubdirectory("vpn-page-").FullName;
        await using var app = await App(directory);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string password = Password();
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        login.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);

        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "daemon.sock")));
        socket.Listen(1);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var pending = client.GetAsync("sessions?page=2&pageSize=2", deadline.Token);
        using var peer = await socket.AcceptAsync(deadline.Token);
        using var stream = new NetworkStream(peer);
        using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
        var request = JsonSerializer.Deserialize<TunnelIpcRequest>((await reader.ReadLineAsync(deadline.Token))!, JsonSerializerOptions.Web)!;
        Assert.Equal("sessions", request.Command);
        Assert.Equal(2, request.Page);
        Assert.Equal(2, request.PageSize);

        var start = DateTimeOffset.UnixEpoch;
        TunnelSessionInfo Row(int i) => new($"{i}", "7", "alice", "research", $"10.9.0.{i + 1}", "192.0.2.5", start, 0, 0)
        {
            SendDiagnostics = pagedDaemon ? new(2, 9, 1, 250, 0.25, 2.5) { TunQueueWaitRecoveredCount = 7 } : null
        };
        // 模拟滚动升级：旧进程只提供完整列表，新进程只提供请求页并附上全站总数。
        TunnelSessionInfo[] rows = pagedDaemon ? [Row(3), Row(4)] : [Row(1), Row(2), Row(3)];
        object reply = pagedDaemon
            ? new { request.RequestId, success = true, code = "OK", sessions = rows, sessionsTotal = 150 }
            : new { request.RequestId, success = true, code = "OK", sessions = rows };
        // 旧 Daemon 的 JSON 中没有发送诊断字段。
        var json = new JsonSerializerOptions(JsonSerializerOptions.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
        await stream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply, json) + "\n"), deadline.Token);
        var data = await Data(await pending);
        Assert.Equal(pagedDaemon ? 150 : 3, data.GetProperty("total").GetInt32());
        Assert.Equal(2, data.GetProperty("page").GetInt32());
        Assert.Equal(2, data.GetProperty("pageSize").GetInt32());
        string[] expected = pagedDaemon ? ["3", "4"] : ["3"];
        Assert.Equal(expected, data.GetProperty("items").EnumerateArray().Select(item => item.GetProperty("id").GetString()));
        var diagnostics = data.GetProperty("items")[0].GetProperty("sendDiagnostics");
        if (pagedDaemon)
        {
            Assert.Equal(2, diagnostics.GetProperty("queueDepth").GetInt32());
            Assert.Equal(9, diagnostics.GetProperty("queuePeak").GetInt32());
            Assert.Equal(1, diagnostics.GetProperty("queueFullCount").GetInt64());
            Assert.Equal(7, diagnostics.GetProperty("tunQueueWaitRecoveredCount").GetInt64());
            Assert.Equal(250, diagnostics.GetProperty("tlsWriteCount").GetInt64());
            Assert.Equal(0.25, diagnostics.GetProperty("tlsWriteAverageMs").GetDouble());
            Assert.Equal(2.5, diagnostics.GetProperty("tlsWriteMaxMs").GetDouble());
        }
        else Assert.Equal(JsonValueKind.Null, diagnostics.ValueKind);
    }
}
