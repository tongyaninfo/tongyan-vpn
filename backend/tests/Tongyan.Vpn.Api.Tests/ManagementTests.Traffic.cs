using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task TrafficQueriesRequireAdminAndKeepHistoryAvailableWhileDaemonIsOffline()
    {
        string directory = TemporaryDirectory(), password = Password();
        await using var app = await App(directory);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        const string history = "traffic/history?from=2026-01-02T08:00:00%2B08:00&to=2026-01-02T00:01:00Z";
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("traffic/live")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(history)).StatusCode);
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        login.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("traffic/live")).StatusCode);
        var historical = await Data(await client.GetAsync(history));
        Assert.Equal(TimeSpan.Zero, historical.GetProperty("from").GetDateTimeOffset().Offset);
        Assert.Equal(0, historical.GetProperty("rxBytes").GetInt64());
        Assert.Equal(0, historical.GetProperty("txBytes").GetInt64());
        Assert.Equal("0", historical.GetProperty("rxBytesExact").GetString());
        Assert.Equal("0", historical.GetProperty("txBytesExact").GetString());
        foreach (string invalid in new[] { "traffic/history", history + "&userId=-1",
            history.Replace("00:01:00Z", "00:01:01Z"), history.Replace("00:01:00Z", "00:01:00"),
            "traffic/live?userIds=1,1", "traffic/live?userIds=1,,2", "traffic/live?after=today" })
        {
            using var response = await client.GetAsync(invalid);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.False((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("success").GetBoolean());
        }

        // 只使用临时 Unix 套接字，核对按页批量查询和游标都经真实 IPC 传递。
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Bind(new UnixDomainSocketEndPoint(Path.Combine(directory, "daemon.sock")));
        socket.Listen(1);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var pending = client.GetAsync("traffic/live?userIds=7,12&after=2026-01-02T00:00:00.000Z", deadline.Token);
        using var peer = await socket.AcceptAsync(deadline.Token);
        using var stream = new NetworkStream(peer);
        using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
        var request = JsonSerializer.Deserialize<TunnelIpcRequest>((await reader.ReadLineAsync(deadline.Token))!, JsonSerializerOptions.Web)!;
        Assert.Equal("traffic", request.Command);
        Assert.Equal(["7", "12"], Assert.IsType<string[]>(request.UserIds));
        var at = new DateTimeOffset(2026, 1, 2, 0, 0, 1, TimeSpan.Zero);
        Assert.Equal(at.AddSeconds(-1), request.After);
        var live = new LiveTraffic(at, [], new() { ["7"] = [new(at, 123, 456)], ["12"] = [new(at, 0, 0)] });
        var reply = new TunnelIpcResponse(request.RequestId, true, "OK", Traffic: live);
        await stream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply, JsonSerializerOptions.Web) + "\n"), deadline.Token);
        var data = await Data(await pending);
        Assert.Empty(data.GetProperty("server").EnumerateArray());
        Assert.Equal(123, data.GetProperty("users").GetProperty("7")[0].GetProperty("rxBytes").GetInt64());
        Assert.Equal(at, data.GetProperty("latest").GetDateTimeOffset());
    }
}
