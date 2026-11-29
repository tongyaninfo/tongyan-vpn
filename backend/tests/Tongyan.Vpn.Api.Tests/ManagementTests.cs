using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    private static string TemporaryDirectory() => Directory.CreateTempSubdirectory("tongyan-vpn-test-").FullName;
    private static string Password() => Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    private static SetupRequest Setup(string password) => new("科研接入", 1443, "operator", password, "vpn.example.test");
    private static GroupRequest Group() => new("实验组", "10.33.0.0/24", ["10.33.1.1"], [], ["10.33.1.0/24"], 60, false, 1300, true);
    private static async Task<WebApplication> App(string path, Action<WebApplicationBuilder>? configure = null)
    {
        var app = VpnApplication.Build([], b =>
        {
            b.Configuration["Vpn:DataDirectory"] = path;
            b.WebHost.UseTestServer();
            configure?.Invoke(b);
        });
        await app.StartAsync();
        return app;
    }
    private static async Task<JsonElement> Data(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("data");
    }

    [Theory]
    [InlineData(null, "127.0.0.1", "127.0.0.1", "localhost", true)]
    [InlineData(null, "192.0.2.10", "192.0.2.20", "192.0.2.20", false)]
    [InlineData("192.0.2.10", "127.0.0.1", "127.0.0.1", "localhost", false)]
    [InlineData("192.0.2.10", "192.0.2.10", "192.0.2.20", "192.0.2.20", true)]
    [InlineData("192.0.2.10", "::ffff:192.0.2.10", "::ffff:192.0.2.20", "192.0.2.20", true)]
    [InlineData("192.0.2.10", "192.0.2.11", "192.0.2.20", "192.0.2.20", false)]
    [InlineData("192.0.2.10", "192.0.2.10", "192.0.2.20", "other.example.test", false)]
    [InlineData("192.0.2.10", "192.0.2.10", "192.0.2.20", "192.0.2.21", false)]
    public async Task FirstSetupChecksConnectionEndpoints(string? allowed, string peer, string local, string host, bool permitted)
    {
        string path = TemporaryDirectory();
        string webRoot = Directory.CreateDirectory(Path.Combine(path, "wwwroot")).FullName;
        await File.WriteAllTextAsync(Path.Combine(webRoot, "index.html"), "<title>Setup</title>");
        await using var app = await App(path, builder =>
        {
            builder.Configuration["Vpn:SetupAllowedAddress"] = allowed;
            builder.Configuration["Vpn:WebRoot"] = webRoot;
        });
        using var client = new HttpClient(app.GetTestServer().CreateHandler(ctx =>
        {
            ctx.Connection.RemoteIpAddress = IPAddress.Parse(peer);
            ctx.Connection.LocalIpAddress = IPAddress.Parse(local);
            ctx.Connection.LocalPort = 8443;
        })) { BaseAddress = new Uri($"https://{host}:8443/") };

        // 浏览器和代理能填写转发头，授权依据应来自连接本身。
        client.DefaultRequestHeaders.Add("Forwarded", "for=192.0.2.10;host=192.0.2.20");
        client.DefaultRequestHeaders.Add("X-Forwarded-For", "192.0.2.10");
        client.DefaultRequestHeaders.Add("X-Forwarded-Host", "192.0.2.20");
        client.DefaultRequestHeaders.Add("Origin", client.BaseAddress.GetLeftPart(UriPartial.Authority));
        const string setup = "/api/admin/v1/setup";
        var readStatus = permitted ? HttpStatusCode.OK : HttpStatusCode.Forbidden;
        Assert.Equal(readStatus, (await client.GetAsync("/setup")).StatusCode);
        Assert.Equal(readStatus, (await client.GetAsync(setup + "/status")).StatusCode);
        var submit = await client.PostAsJsonAsync(setup, Setup(Password()));
        Assert.Equal(permitted ? HttpStatusCode.Created : HttpStatusCode.Forbidden, submit.StatusCode);
        Assert.Equal(permitted, new VpnStore(path).IsInitialized());
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("192.0.2.0/24")]
    public async Task WildcardOrSubnetCannotAuthorizeFirstSetup(string value)
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            App(TemporaryDirectory(), builder => builder.Configuration["Vpn:SetupAllowedAddress"] = value));
        Assert.Contains("Vpn:SetupAllowedAddress", error.Message);
    }

    [Fact]
    public async Task FirstRunLoginRoleCsrfRevisionAndOfflineDaemon()
    {
        string path = TemporaryDirectory(), secret = Password();
        await using var app = await App(path);
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        const string api = "/api/admin/v1";
        var index = await client.GetAsync("/");
        Assert.Equal("/setup", index.Headers.Location?.OriginalString);
        var status = await Data(await client.GetAsync(api + "/setup/status"));
        Assert.Equal("通研VPN", status.GetProperty("title").GetString());
        var remote = new HttpRequestMessage(HttpMethod.Post, api + "/setup") { Content = JsonContent.Create(Setup(secret)) };
        remote.Headers.Host = "vpn.example.test";
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(remote)).StatusCode);
        var initial = await Data(await client.PostAsJsonAsync(api + "/setup", Setup(secret)));
        Assert.Equal(1443, initial.GetProperty("vpnPort").GetInt32());
        // 首次设置已换成配置的身份；返回的详情应与新握手共用该上下文。
        Assert.Equal("vpn.example.test", initial.GetProperty("certificateInfo").GetProperty("subject").GetProperty("commonName")[0].GetString());
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync(api + "/setup", Setup(secret))).StatusCode);
        var login = await client.PostAsJsonAsync(api + "/auth/login", new LoginRequest("operator", secret));
        var identity = await Data(login);
        string cookie = login.Headers.GetValues("Set-Cookie").Single();
        Assert.Contains("httponly", cookie.ToLowerInvariant());
        client.DefaultRequestHeaders.Add("Cookie", cookie.Split(';')[0]);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsJsonAsync(api + "/groups", Group())).StatusCode);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());
        var missingPermissions = JsonSerializer.SerializeToNode(Group(), JsonSerializerOptions.Web)!.AsObject();
        Assert.DoesNotContain("routes", missingPermissions.Select(p => p.Key));
        missingPermissions["routes"] = missingPermissions["allowedNetworks"]!.DeepClone();
        missingPermissions.Remove("allowedNetworks");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(api + "/groups", missingPermissions)).StatusCode);
        var group = await Data(await client.PostAsJsonAsync(api + "/groups", Group()));
        Assert.Equal(group.GetProperty("allowedNetworks").GetRawText(), group.GetProperty("routes").GetRawText());
        string groupId = group.GetProperty("id").GetString()!;
        var changed = Group() with { Revision = 1, SessionTimeoutMinutes = 120 };
        Assert.Equal(HttpStatusCode.OK, (await client.PutAsJsonAsync(api + "/groups/" + groupId, changed)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await client.PutAsJsonAsync(api + "/groups/" + groupId, changed)).StatusCode);
        var userPassword = Password();
        var regular = new UserRequest("reader", "User", true, [groupId], userPassword);
        await Data(await client.PostAsJsonAsync(api + "/users", regular));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync(api + "/auth/login", new LoginRequest("reader", userPassword))).StatusCode);
        var offline = await client.GetAsync(api + "/sessions");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, offline.StatusCode);
        var offlineResult = await offline.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("TUNNEL_UNAVAILABLE", offlineResult.GetProperty("code").GetString());
        Assert.Equal("IPC_NOT_FOUND", offlineResult.GetProperty("data").GetProperty("reason").GetString());
        var users = await Data(await client.GetAsync(api + "/users"));
        Assert.Equal(2, users.GetProperty("total").GetInt32());
        Assert.Equal(1, users.GetProperty("page").GetInt32());
        string adminId = identity.GetProperty("id").GetString()!;
        Assert.Equal(HttpStatusCode.Conflict, (await client.DeleteAsync(api + "/users/" + adminId + "?revision=1")).StatusCode);
        var audit = await Data(await client.GetAsync(api + "/audit"));
        Assert.Contains(audit.GetProperty("items").EnumerateArray(), x => x.GetProperty("action").GetString() == "group.update");
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync(api + "/auth/logout", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync(api + "/auth/me")).StatusCode);
    }

    [Fact]
    public async Task UsersSearchByUsernameOrEmailBeforePaging()
    {
        string path = TemporaryDirectory(), password = Password();
        await using var app = await App(path);
        var store = new VpnStore(path);
        store.Setup(Setup(password));
        store.SaveUser(null, new UserRequest("alpha", "User", true, [], Password()) { Email = "ops+TEAM_a@example.test" }, "operator");
        store.SaveUser(null, new UserRequest("team_b", "User", true, [], Password()), "operator");
        store.SaveUser(null, new UserRequest("team-other", "User", true, [], Password()), "operator");

        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var login = store.LoginAdmin("operator", password, "local")!;
        client.DefaultRequestHeaders.Add("Cookie", "__Host-tongyan-admin=" + login.Cookie);
        // 下划线按字面匹配，邮箱缺失的旧账号仍可按用户名查出。
        const string query = "users?search=%20TEAM_%20&pageSize=1&page=";
        var first = await Data(await client.GetAsync(query + "1"));
        var second = await Data(await client.GetAsync(query + "2"));
        var empty = await Data(await client.GetAsync(query + "3"));
        Assert.Equal(2, first.GetProperty("total").GetInt32());
        Assert.Equal(2, second.GetProperty("total").GetInt32());
        Assert.Equal(2, empty.GetProperty("total").GetInt32());
        Assert.Equal("alpha", Assert.Single(first.GetProperty("items").EnumerateArray()).GetProperty("username").GetString());
        Assert.Equal("team_b", Assert.Single(second.GetProperty("items").EnumerateArray()).GetProperty("username").GetString());
        Assert.Empty(empty.GetProperty("items").EnumerateArray());

        var noMatch = await Data(await client.GetAsync("users?search=%25"));
        Assert.Equal(0, noMatch.GetProperty("total").GetInt32());
        Assert.Empty(noMatch.GetProperty("items").EnumerateArray());
        var cleared = await Data(await client.GetAsync("users?search=%20"));
        Assert.Equal(4, cleared.GetProperty("total").GetInt32());
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("users?search=" + new string('a', 255))).StatusCode);
    }

    [Fact]
    public async Task SetupRacePersistenceAndCertificateProtection()
    {
        var path = TemporaryDirectory();
        var db = new VpnStore(path); db.Migrate();
        var before = db.LoadServerCertificateContext(true).TargetCertificate.GetCertHashString();
        Assert.Equal(before, new VpnStore(path).LoadServerCertificateContext(true).TargetCertificate.GetCertHashString());
        var input = Setup(Password()) with { Hostname = "localhost" };
        var attempts = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => Task.Run(() =>
        {
            try { new VpnStore(path).Setup(input); return 201; } catch (StoreFault fault) { return fault.Status; }
        })));
        Assert.Equal(new[] { 201, 409 }, attempts.OrderBy(x => x));
        var reopened = new VpnStore(path);
        reopened.Migrate();
        using var cert = reopened.LoadServerCertificate();
        Assert.Equal(before, cert.GetCertHashString());
        Assert.Equal(db.GetSettings(), reopened.GetSettings());
        Assert.True(cert.MatchesHostname("localhost"));
        using var sql = new SqliteConnection($"Data Source={Path.Combine(path, "vpn.sqlite3")}");
        sql.Open();
        using var command = sql.CreateCommand();
        command.CommandText = "SELECT certificate_file FROM settings";
        string file = (string)command.ExecuteScalar()!;
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(path, file)));
        command.CommandText = "PRAGMA journal_mode";
        Assert.Equal("wal", command.ExecuteScalar());
    }

    [Theory]
    [InlineData("通研专线VPN", "通研VPN")]
    [InlineData("通研 VPN", "通研VPN")]
    [InlineData("研发通研专线VPN", "研发通研专线VPN")]
    public void SavedServerTitleUsesCurrentBrandForLegacyProductNames(string storedTitle, string expectedTitle)
    {
        var path = TemporaryDirectory();
        var store = new VpnStore(path);
        store.Migrate();
        store.Setup(Setup(Password()));
        using var sql = new SqliteConnection($"Data Source={Path.Combine(path, "vpn.sqlite3")}");
        sql.Open();
        using var command = sql.CreateCommand();
        command.CommandText = "UPDATE settings SET title=$title";
        command.Parameters.AddWithValue("$title", storedTitle);
        command.ExecuteNonQuery();

        Assert.Equal(expectedTitle, store.GetSettings()!.Title);
    }

    [Fact]
    public void MembershipPolicyAndLeaseAuditAreConsistent()
    {
        var store = new VpnStore(TemporaryDirectory()); store.Migrate();
        var secret = Password();
        store.Setup(Setup(secret));
        var group = store.SaveGroup(null, Group(), "operator");
        string pass = Password();
        var regular = new UserRequest("engineer", "User", true, [group.Id], pass);
        var user = store.SaveUser(null, regular, "operator");
        Assert.Null(store.AuthenticateVpn("operator", secret, group.Name));
        Assert.Equal(group.Id, store.AuthenticateVpn(user.Username, pass, group.Name)!.Group.Id);
        var info = new TunnelSessionInfo("1001", user.Id, user.Username, group.Name, "10.33.0.4", "192.0.2.1", DateTimeOffset.UtcNow, 100, 20);
        store.StartTunnel(info, group.Revision);
        Assert.Throws<StoreFault>(() => store.StartTunnel(info with { Id = "1002" }, group.Revision));
        store.EndTunnel(info, "normal");
        store.StartTunnel(info with { Id = "1002" }, group.Revision);
        store.RecoverTunnels();
        Assert.Contains(store.ListHistory().Items, s => s.Reason == "daemon_restarted");
        var batch = store.GetActiveAccess([(user.Id, group.Id), (user.Id, group.Id)]);
        Assert.Equal(user.Revision, batch[(user.Id, group.Id)]);
        var changed = store.SaveUser(user.Id, regular with { Revision = 1, Password = Password(), Reason = "测试轮换", Confirmed = true }, "operator");
        Assert.Equal(changed.Revision, store.GetActiveAccess([(user.Id, group.Id)])[(user.Id, group.Id)]);
        Assert.Throws<StoreFault>(() => store.StartTunnel(info with { Id = "1003" }, group.Revision, user.Revision));
        store.SaveUser(user.Id, regular with { Revision = 2, Enabled = false, Password = null }, "operator");
        Assert.Empty(store.GetActiveAccess([(user.Id, group.Id)]));
        Assert.Null(store.ValidateVpnAccess(user.Id, group.Name));
    }
    [Fact]
    public void InvalidCertificateLeavesSetupOpen()
    {
        var store = new VpnStore(TemporaryDirectory()); store.Migrate();
        var input = Setup(Password()) with { CertificatePem = "invalid", PrivateKeyPem = "invalid" };
        Assert.Throws<StoreFault>(() => store.Setup(input));
        Assert.False(store.IsInitialized());
        using var certificate = VpnStore.CreateSelfSigned(input.Hostname!);
        using var rsa = certificate.GetRSAPrivateKey();
        store.Setup(input with { CertificatePem = certificate.ExportCertificatePem(), PrivateKeyPem = rsa!.ExportPkcs8PrivateKeyPem() });
        using var actual = store.LoadServerCertificate();
        Assert.Equal(certificate.Thumbprint, actual.Thumbprint);
    }

    [Theory]
    [InlineData(false, "0.0.0.0/0", "192.0.2.10/32", "192.0.2.10/32")]
    [InlineData(false, "192.0.2.10/32", "0.0.0.0/0", "192.0.2.10/32")]
    [InlineData(false, "192.0.2.0/24", "198.51.100.0/24", "")]
    [InlineData(false, "", "192.0.2.0/24", "")]
    [InlineData(false, "192.0.2.0/24", "", "")]
    [InlineData(true, "", "192.0.2.0/24", "192.0.2.0/24")]
    [InlineData(true, "0.0.0.0/0", "", "")]
    public void LegacyGroupsKeepStoredPermissionsUntilSaved(bool fullTunnel, string route, string permission, string expected)
    {
        static string[] List(string cidr) => cidr.Length == 0 ? [] : [cidr];
        var store = new VpnStore(TemporaryDirectory()); store.Migrate();
        store.Setup(Setup(Password()));
        var request = Group() with { FullTunnel = fullTunnel, Routes = List(route), AllowedNetworks = List(permission),
            ExcludedRoutes = ["203.0.113.0/24"], AllowIntraGroupAccess = false };
        var group = store.SaveGroup(null, request, "operator");
        string[] savedNetworks = fullTunnel ? ["0.0.0.0/0"] : List(expected);
        Assert.Equal(savedNetworks, group.AllowedNetworks);
        string password = Password();
        var member = store.SaveUser(null, new("member", "User", true, [group.Id], password), "operator");

        // 直接写入旧版配置值，覆盖未编辑过的历史数据库行，再走管理列表与数据面认证两个入口。
        using var db = new SqliteConnection($"Data Source={Path.Combine(store.DataDirectory, "vpn.sqlite3")}");
        db.Open();
        using var sql = db.CreateCommand();
        sql.CommandText = "UPDATE vpn_groups SET routes=$routes,allowed_networks=$allowed WHERE id=$id";
        sql.Parameters.AddWithValue("$routes", JsonSerializer.Serialize(request.Routes));
        sql.Parameters.AddWithValue("$allowed", JsonSerializer.Serialize(request.AllowedNetworks));
        sql.Parameters.AddWithValue("$id", group.Id);
        Assert.Equal(1, sql.ExecuteNonQuery());
        var current = Assert.Single(store.ListGroups().Items);
        Assert.Equal(List(expected), current.AllowedNetworks);
        Assert.Equal(current.AllowedNetworks, current.Routes);
        Assert.Equal(group.Revision, current.Revision);
        Assert.Equal(current.AllowedNetworks, store.AuthenticateVpn("member", password, group.Name)!.Group.AllowedNetworks);

        var updated = store.SaveGroup(group.Id, request with { Routes = null, AllowedNetworks = current.AllowedNetworks, Revision = current.Revision }, "operator");
        Assert.Equal(savedNetworks, updated.AllowedNetworks);
        Assert.Equal(request.ExcludedRoutes, updated.ExcludedRoutes);
        Assert.False(updated.AllowIntraGroupAccess);
        Assert.Equal(savedNetworks, store.ValidateVpnAccess(member.Id, group.Name)!.Group.AllowedNetworks);
        sql.CommandText = "SELECT routes = allowed_networks FROM vpn_groups WHERE id=$id";
        Assert.Equal(1L, sql.ExecuteScalar());
    }

    [Fact]
    public async Task FullTunnelGroupRequestsAlwaysSaveAllIpv4()
    {
        string password = Password();
        await using var app = await App(TemporaryDirectory());
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var admin = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());

        var request = Group() with { FullTunnel = true, Routes = ["192.0.2.5/32"] };
        var body = JsonSerializer.SerializeToNode(request, JsonSerializerOptions.Web)!.AsObject();
        body.Remove("allowedNetworks");
        var created = await Data(await http.PostAsJsonAsync("groups", body));
        Assert.Equal("0.0.0.0/0", Assert.Single(created.GetProperty("allowedNetworks").EnumerateArray()).GetString());
        string route = "groups/" + created.GetProperty("id").GetString();
        var resaved = await Data(await http.PutAsJsonAsync(route, request with { Revision = 1 }));
        Assert.Equal("0.0.0.0/0", Assert.Single(resaved.GetProperty("routes").EnumerateArray()).GetString());
        var split = await Data(await http.PutAsJsonAsync(route, Group() with { Revision = 2 }));
        Assert.Equal(Group().AllowedNetworks, split.GetProperty("allowedNetworks").Deserialize<string[]>());
    }

    [Fact]
    public void LegacyIntersectionOfTwoFullLengthListsCanBeSavedAgain()
    {
        var store = new VpnStore(TemporaryDirectory()); store.Migrate();
        store.Setup(Setup(Password()));
        string[] Hosts(int subnet) => Enumerable.Range(1, 63).Select(i => $"192.0.{subnet}.{2 * i}/32").ToArray();
        var request = Group() with
        {
            Routes = ["192.0.2.0/24", .. Hosts(3)],
            AllowedNetworks = ["192.0.3.0/24", .. Hosts(2)]
        };
        var group = store.SaveGroup(null, request, "operator");
        Assert.Equal(Hosts(2).Concat(Hosts(3)).Order(), group.AllowedNetworks.Order());
        var updated = store.SaveGroup(group.Id, request with { Routes = null, AllowedNetworks = group.AllowedNetworks, Revision = 1 }, "operator");
        Assert.Equal(group.AllowedNetworks, updated.AllowedNetworks);
    }

    [Fact]
    public void GroupAddressExpressionsRoundTripAsExactCidrs()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        store.Setup(Setup(Password()));
        var request = Group() with
        {
            AllowedNetworks = [" 192.0.2.0，192.0.2.0/24,192.0.2.0/32 \r\n192.168.188.1 - 192.168.188.20 "],
            ExcludedRoutes = ["192.0.2.255-192.0.3.0，255.255.255.255-255.255.255.255"]
        };
        var group = store.SaveGroup(null, request, "operator");
        string[] included = ["192.0.2.0/24", "192.0.2.0/32", "192.168.188.1/32", "192.168.188.2/31",
            "192.168.188.4/30", "192.168.188.8/29", "192.168.188.16/30", "192.168.188.20/32"];
        Assert.Equal(included, group.AllowedNetworks);
        Assert.Equal(new[] { "192.0.2.255/32", "192.0.3.0/32", "255.255.255.255/32" }, group.ExcludedRoutes);
        var reloaded = Assert.Single(new VpnStore(store.DataDirectory).ListGroups().Items);
        Assert.Equal(group.AllowedNetworks, reloaded.AllowedNetworks);
        Assert.Equal(group.ExcludedRoutes, reloaded.ExcludedRoutes);

        // 整个 IPv4 空间可用一个 CIDR 表达；旧客户端另传的包含路由仍与允许清单取交集。
        var fullRange = request with { AllowedNetworks = ["0.0.0.0-255.255.255.255"], Revision = group.Revision };
        var all = store.SaveGroup(group.Id, fullRange, "operator");
        Assert.Equal(new[] { "0.0.0.0/0" }, all.AllowedNetworks);
        var restricted = store.SaveGroup(group.Id, fullRange with { Routes = ["0.0.0.0，198.51.100.7"], Revision = all.Revision }, "operator");
        Assert.Equal(new[] { "0.0.0.0/24", "198.51.100.7/32" }, restricted.AllowedNetworks);
    }

    [Fact]
    public void InvalidGroupAddressExpressionsAreRejectedWithoutChangingThePolicy()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        store.Setup(Setup(Password()));
        var original = store.SaveGroup(null, Group(), "operator");
        var update = Group() with { Revision = original.Revision };
        void Invalid(GroupRequest request) =>
            Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveGroup(original.Id, request, "operator")).Status);
        foreach (var bad in new[] { "192.0.2.20-192.0.2.1", "192.0.2.1-", "192.0.2.1-20", "192.0.2.1/24",
                     "192.0.2.1,::1", "192.0.2.256", "192.0.2", "192.0.2.01", "127.1-192.0.2.20" })
            Invalid(update with { AllowedNetworks = [bad] });
        Invalid(update with { AllowedNetworks = [new string(' ', 8193)] });
        Invalid(update with { AllowedNetworks = [string.Join(',', Enumerable.Repeat("192.0.2.1", 129))] });
        string[] largeRanges = ["0.0.0.1-63.255.255.254", "64.0.0.1-127.255.255.254", "128.0.0.1-191.255.255.254"];
        Invalid(update with { AllowedNetworks = largeRanges });
        Invalid(update with { ExcludedRoutes = largeRanges[..2] });
        var current = Assert.Single(store.ListGroups().Items);
        Assert.Equal(original.Revision, current.Revision);
        Assert.Equal(original.AllowedNetworks, current.AllowedNetworks);
        Assert.DoesNotContain(store.ListAudit().Items, item => item.Action == "group.update");
    }
}
