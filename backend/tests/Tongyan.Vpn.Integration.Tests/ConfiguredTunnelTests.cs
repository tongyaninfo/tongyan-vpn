using System.IO.Pipelines;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Shared.Service.impl;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task AccountWithSevenCharacterPasswordCanAuthenticateAndDriveRealTunnel()
    {
        string data = Directory.CreateTempSubdirectory("tongyan-admin-tunnel-").FullName;
        string adminPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        string vpnPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(4))[..7];
        await using var app = VpnApplication.Build([], options =>
        {
            options.Configuration["Vpn:DataDirectory"] = data;
            options.WebHost.UseTestServer();
        });
        await app.StartAsync();
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        using var setup = await http.PostAsJsonAsync("setup", new SetupRequest("Test portal", 9444, "owner", adminPassword));
        setup.EnsureSuccessStatusCode();
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("owner", adminPassword));
        var admin = (await Data(login)).Deserialize<AdminIdentity>(JsonSerializerOptions.Web)!;
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.CsrfToken);
        // 通过管理 API 保存 7 位下限，后续沿用真实 SQLite 口令哈希及 VPN XML 认证链路。
        using var policy = await http.PutAsJsonAsync("settings/password-policy", PasswordPolicy.Default with { MinimumLength = 7 });
        policy.EnsureSuccessStatusCode();
        var group = new GroupRequest("office", "192.0.2.0/29", [], ["198.51.100.7，198.51.100.9"],
            ["198.51.100.0, 192.168.188.1-192.168.188.20"], 60, false, 1400, true)
            { WelcomeBanner = "欢迎进入办公组" };
        var alternate = group with { Name = "administration", AddressPool = "192.0.2.8/29", WelcomeBanner = "欢迎进入管理组" };
        using var otherGroup = await http.PostAsJsonAsync("groups", alternate);
        string otherGroupId = (await Data(otherGroup)).GetProperty("id").GetString()!;
        using var disabled = await http.PostAsJsonAsync("groups", group with { Name = "retired", AddressPool = "192.0.2.16/29", Enabled = false });
        disabled.EnsureSuccessStatusCode();
        using var saved = await http.PostAsJsonAsync("groups", group);
        string groupId = (await Data(saved)).GetProperty("id").GetString()!;
        using var created = await http.PostAsJsonAsync("users",
            new UserRequest("member", "User", true, [groupId, otherGroupId], vpnPassword));
        string member = (await Data(created)).GetProperty("id").GetString()!;
        using var officeOnly = await http.PostAsJsonAsync("users",
            new UserRequest("office-only", "User", true, [groupId], vpnPassword));
        string officeOnlyId = (await Data(officeOnly)).GetProperty("id").GetString()!;

        // 复现 v6 已保存的最小配额，验证旧数据库中的数值不会影响新 Daemon 的多端接入。
        using (var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(data, "vpn.sqlite3") }.ToString()))
        {
            db.Open();
            using var limits = db.CreateCommand();
            limits.CommandText = "UPDATE vpn_groups SET max_sessions=1, max_group_sessions=1";
            Assert.Equal(3, limits.ExecuteNonQuery());
        }

        // 使用独立的数据面仓储和 WorkerId，与两个进程共用同一数据库的生产路径一致。
        var store = new VpnStore(data, 2);
        store.Migrate();
        var ids = new YiteIdService(2);
        var sessionAudit = new SessionResourceAudit(TimeProvider.System, store.WriteSessionAuditBatch, _ => { });
        var registry = new TunnelRegistry(ids.NewId, (session, policy, user) => store.StartTunnel(session, policy, user, collectResources: true),
            store.EndTunnel, () => throw new InvalidOperationException("Lease persistence failed."), sessionAudit);
        using var tun = new MemoryDevice();
        int passwordChecks = 0;
        VpnIdentity? CheckPassword(string username, string password, string? groupName, string source)
        {
            passwordChecks++;
            return store.AuthenticateVpn(username, password, groupName, source);
        }
        var endpoint = new VpnEndpoint(store.GetSettings()!, store.GetVpnGroups, CheckPassword,
            store.ValidateVpnAccess, tun, registry);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;

        // 合成连接复现 Cisco 官方 Group Selection → User Authentication 流程，每次 POST 使用独立流。
        async Task<(List<string> Headers, XElement Xml)> Exchange(XElement body)
        {
            string xml = body.ToString(SaveOptions.DisableFormatting);
            string headers = $"POST / HTTP/1.1\r\nConnection: close\r\nX-Aggregate-Auth: 1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {Encoding.UTF8.GetByteCount(xml)}\r\n\r\n";
            using var request = new MemoryStream(Encoding.UTF8.GetBytes(headers + xml));
            using var result = new MemoryStream();
            await endpoint.ServeAuthenticatedAsync(request, result, "203.0.113.20", token);
            result.Position = 0;
            var (lines, response) = await ReadHttpAsync(result, token);
            return (lines, XElement.Parse(response));
        }
        static XElement Message(string type, params XElement[] fields) => new("config-auth",
            new XAttribute("type", type), new XAttribute("aggregate-auth-version", "2"), fields);
        var initial = await Exchange(Message("init"));
        Assert.Empty(initial.Xml.Descendants("banner"));
        Assert.Contains("X-Aggregate-Auth: 1", initial.Headers);
        Assert.Equal(new[] { "administration", "office" }, initial.Xml.Descendants("option").Select(o => o.Value));
        Assert.Equal("administration", (string?)initial.Xml.Element("opaque")?.Element("group-alias"));
        var selection = await Exchange(Message("init", new XElement("group-select", "office")));
        Assert.Empty(selection.Xml.Descendants("banner"));
        Assert.Equal("office", Assert.Single(selection.Xml.Descendants("option"), o => (string?)o.Attribute("selected") == "true").Value);
        XElement Credentials(string secret, string username = "member") => new("auth", new XElement("username", username), new XElement("password", secret));

        // 模拟客户端用上一张表单的 opaque 重选另一组。即使夹带正确口令，也必须先返回新表单。
        // 单独提交组选项同样只刷新表单，并保证只使用第一个选项的客户端能够保留选择。
        foreach (var body in new[]
        {
            Message("auth-reply", initial.Xml.Element("opaque")!, new XElement("group-select", "office"), Credentials(vpnPassword)),
            Message("auth-reply", selection.Xml.Element("opaque")!, new XElement("group-select", "office")),
        })
        {
            var refresh = await Exchange(body);
            Assert.Equal("HTTP/1.1 200 OK", refresh.Headers[0]);
            Assert.Equal("auth-request", (string?)refresh.Xml.Attribute("type"));
            Assert.Equal("office", (string?)refresh.Xml.Element("opaque")?.Element("group-alias"));
            Assert.Equal(new[] { "office", "administration" }, refresh.Xml.Descendants("option").Select(option => option.Value));
            Assert.Empty(refresh.Xml.Descendants("error"));
            Assert.Null(refresh.Xml.Element("session-token"));
            Assert.DoesNotContain(refresh.Headers, h => h.StartsWith("Set-Cookie:", StringComparison.OrdinalIgnoreCase));
        }
        Assert.Equal(0, passwordChecks);

        foreach (string invalidGroup in new[] { "retired", "missing", "" })
        {
            var denied = await Exchange(Message("auth-reply", new XElement("group-select", invalidGroup), Credentials(vpnPassword)));
            Assert.Null(denied.Xml.Element("session-token"));
            Assert.Empty(denied.Xml.Descendants("banner"));
            Assert.DoesNotContain(denied.Headers, h => h.StartsWith("Set-Cookie:", StringComparison.OrdinalIgnoreCase));
        }
        var nonMember = await Exchange(Message("auth-reply", initial.Xml.Element("opaque")!, Credentials(vpnPassword, "office-only")));
        Assert.NotNull(nonMember.Xml.Descendants("error").SingleOrDefault());
        Assert.Null(nonMember.Xml.Element("session-token"));
        Assert.Empty(nonMember.Xml.Descendants("banner"));
        var rejected = await Exchange(Message("auth-reply", selection.Xml.Element("opaque")!, Credentials(vpnPassword + "x")));
        Assert.Null(rejected.Xml.Element("session-token"));
        Assert.Empty(rejected.Xml.Descendants("banner"));
        Assert.Equal("office", (string?)rejected.Xml.Element("opaque")?.Element("tunnel-group"));
        var accepted = await Exchange(Message("auth-reply", rejected.Xml.Element("opaque")!, new XElement("group-select", "office"), Credentials(vpnPassword)));
        Assert.Equal("HTTP/1.1 200 OK", accepted.Headers[0]);
        Assert.Equal("complete", (string?)accepted.Xml.Attribute("type"));
        Assert.NotNull(accepted.Xml.Element("session-id"));
        Assert.Equal(group.WelcomeBanner, Assert.Single(accepted.Xml.Element("auth")!.Elements("banner")).Value);
        var ticket = accepted.Xml.Element("session-token")!.Value;
        // 同一账号重新选择另一成员组，字幕来自本次认证结果。
        var asAdminGroupMember = await Exchange(Message("auth-reply", initial.Xml.Element("opaque")!, Credentials(vpnPassword)));
        Assert.Equal(alternate.WelcomeBanner, Assert.Single(asAdminGroupMember.Xml.Element("auth")!.Elements("banner")).Value);

        var clientToServer = new Pipe();
        var serverToClient = new Pipe();
        using var send = clientToServer.Writer.AsStream();
        using var receive = new BufferedStream(serverToClient.Reader.AsStream());
        var run = endpoint.ServeAuthenticatedAsync(clientToServer.Reader.AsStream(),
            serverToClient.Writer.AsStream(), "203.0.113.20", token);
        await send.WriteAsync(Encoding.ASCII.GetBytes(
            $"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn={ticket}\r\n\r\n"), token);
        var (headers, _) = await ReadHttpAsync(receive, token);
        Assert.Equal("HTTP/1.1 200 CONNECTED", headers[0]);
        Assert.Contains("X-CSTP-Address: 192.0.2.2", headers);
        Assert.Contains("X-CSTP-Split-Include: 198.51.100.0/255.255.255.0", headers);
        Assert.Contains("X-CSTP-Split-Include: 192.168.188.8/255.255.255.248", headers);
        Assert.Contains("X-CSTP-Split-Exclude: 198.51.100.7/255.255.255.255", headers);
        Assert.Contains("X-CSTP-Split-Exclude: 198.51.100.9/255.255.255.255", headers);

        // 保持首条连接在线，分别接入同账号的第二台设备、另一账号和另一个组，逐会话核对访问资源。
        async Task<List<string>> ConnectOnce(XElement success, byte[] payload)
        {
            string cookie = success.Element("session-token")!.Value;
            using var input = new MemoryStream();
            input.Write(Encoding.ASCII.GetBytes($"CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nCookie: webvpn={cookie}\r\n\r\n"));
            input.Write(CstpCodec.Encode(CstpFrameType.Data, payload));
            input.Write(CstpCodec.Encode(CstpFrameType.Disconnect, []));
            input.Position = 0;
            using var output = new MemoryStream();
            await endpoint.ServeAuthenticatedAsync(input, output, "203.0.113.20", token, established: () => Assert.Equal(2, registry.Active().Length));
            output.Position = 0;
            return (await ReadHttpAsync(output, token)).Item1;
        }
        var repeat = await Exchange(Message("auth-reply", selection.Xml.Element("opaque")!, Credentials(vpnPassword)));
        var secondPacket = Packet("192.0.2.3", "198.51.100.12");
        Assert.Equal("HTTP/1.1 200 CONNECTED", (await ConnectOnce(repeat.Xml, secondPacket))[0]);
        Assert.Equal(secondPacket, await tun.Written.Reader.ReadAsync(token));
        var colleague = await Exchange(Message("auth-reply", selection.Xml.Element("opaque")!, Credentials(vpnPassword, "office-only")));
        var colleaguePacket = Packet("192.0.2.3", "198.51.100.13");
        Assert.Equal("HTTP/1.1 200 CONNECTED", (await ConnectOnce(colleague.Xml, colleaguePacket))[0]);
        Assert.Equal(colleaguePacket, await tun.Written.Reader.ReadAsync(token));
        var otherPacket = Packet("192.0.2.10", "198.51.100.22");
        var otherHeaders = await ConnectOnce(asAdminGroupMember.Xml, otherPacket);
        Assert.Equal("HTTP/1.1 200 CONNECTED", otherHeaders[0]);
        Assert.Contains("X-CSTP-Address: 192.0.2.10", otherHeaders);
        Assert.Equal(otherPacket, await tun.Written.Reader.ReadAsync(token));

        // 越界包先到达，随后只应从对端读到区间内的包，流量计数也只包含被转发的包。
        await send.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, Packet("192.0.2.2", "192.168.188.0")), token);
        var outgoing = Packet("192.0.2.2", "192.168.188.1");
        await send.WriteAsync(CstpCodec.Encode(CstpFrameType.Data, outgoing), token);
        Assert.Equal(outgoing, await tun.Written.Reader.ReadAsync(token));
        registry.RouteToClient(Packet("192.168.188.21", "192.0.2.2"));
        var incoming = Packet("192.168.188.20", "192.0.2.2");
        registry.RouteToClient(incoming);
        byte[] frame = new byte[CstpCodec.HeaderSize + incoming.Length];
        await receive.ReadExactlyAsync(frame, token);
        Assert.Equal(CstpCodec.Encode(CstpFrameType.Data, incoming), frame);
        await send.WriteAsync(CstpCodec.Encode(CstpFrameType.Disconnect, [0xb0]), token);
        await run.WaitAsync(token);

        using var history = await http.GetAsync("session-history");
        var records = (await Data(history)).GetProperty("items").EnumerateArray()
            .ToDictionary(r => (r.GetProperty("userId").GetString()!, r.GetProperty("address").GetString()!));
        Assert.Equal(4, records.Count);
        foreach (var (userId, address, expectedGroupId, target) in new[] {
            (member, "192.0.2.2", groupId, "192.168.188.1"), (member, "192.0.2.3", groupId, "198.51.100.12"),
            (officeOnlyId, "192.0.2.3", groupId, "198.51.100.13"), (member, "192.0.2.10", otherGroupId, "198.51.100.22") })
        {
            var detail = store.QuerySessionResources(records[(userId, address)].GetProperty("id").GetString()!, new(), 1, 10);
            Assert.Equal((userId, expectedGroupId, "203.0.113.20", "complete"),
                (detail.Session.UserId, detail.Session.GroupId, detail.Session.RemoteAddress, detail.Session.AuditState));
            var resource = Assert.Single(detail.Resources.Items);
            Assert.Equal((target, 1L, 20L), (resource.TargetIp, resource.Packets, resource.Bytes));
        }
        var record = records[(member, "192.0.2.2")];
        Assert.Equal(outgoing.Length, record.GetProperty("bytesReceived").GetInt64());
        Assert.Equal(incoming.Length, record.GetProperty("bytesSent").GetInt64());
        Assert.NotEqual(JsonValueKind.Null, record.GetProperty("endedAt").ValueKind);
        using var audit = await http.GetAsync("audit");
        Assert.Contains((await Data(audit)).GetProperty("items").EnumerateArray(),
            row => row.GetProperty("action").GetString() == "vpn.login");
        using var disableOffice = await http.PutAsJsonAsync($"groups/{groupId}", group with { Enabled = false, Revision = 1 });
        disableOffice.EnsureSuccessStatusCode();
        using var disableOther = await http.PutAsJsonAsync($"groups/{otherGroupId}", alternate with { Enabled = false, Revision = 1 });
        disableOther.EnsureSuccessStatusCode();
        var unavailable = await Exchange(Message("init"));
        Assert.Equal("HTTP/1.1 503 Service Unavailable", unavailable.Headers[0]);
        Assert.NotNull(unavailable.Xml.Descendants("error").SingleOrDefault());
        Assert.Empty(unavailable.Xml.Descendants("form"));
    }

    private static async Task<JsonElement> Data(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("data");
    }
}
