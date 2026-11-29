using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task UserMultiLoginDefaultsOnAndLegacyUpdatesPreserveSingleLogin()
    {
        string directory = TemporaryDirectory(), password = Password();
        await using var app = await App(directory);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var admin = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());

        var store = new VpnStore(directory);
        var first = store.SaveGroup(null, Group(), "operator");
        var second = store.SaveGroup(null, Group() with { Name = "backup", AddressPool = "10.34.0.0/24" }, "operator");
        var request = new UserRequest("member", "Admin", true, [first.Id, second.Id], Password());
        var created = await Data(await http.PostAsJsonAsync("users", request));
        Assert.True(created.GetProperty("allowMultiLogin").GetBoolean());
        string id = created.GetProperty("id").GetString()!, route = "users/" + id;
        var adminCookie = store.LoginAdmin(request.Username, request.Password!, "192.0.2.8")!.Cookie;
        var original = store.AuthenticateVpn(request.Username, request.Password!, first.Name)!;
        var single = request with { AllowMultiLogin = false, GroupIds = [second.Id, first.Id], Password = null, Revision = 1 };
        var saved = await Data(await http.PutAsJsonAsync(route, single));
        Assert.False(saved.GetProperty("allowMultiLogin").GetBoolean());
        Assert.Equal(2, saved.GetProperty("revision").GetInt32());
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(route, single with { AllowMultiLogin = true })).StatusCode);
        Assert.Contains(store.ListAudit().Items, row => row.Action == "user.update" && row.Target == $"{id} allowMultiLogin=false");

        var legacy = JsonSerializer.SerializeToNode(single with { AllowMultiLogin = null, Revision = 2 }, JsonSerializerOptions.Web)!.AsObject();
        Assert.False(legacy.ContainsKey("allowMultiLogin"));
        var preserved = await Data(await http.PutAsJsonAsync(route, legacy));
        Assert.False(preserved.GetProperty("allowMultiLogin").GetBoolean());
        Assert.Equal(original.UserRevision, store.GetActiveAccess([(id, first.Id)])[(id, first.Id)]);
        Assert.Equal(original.UserRevision, store.ValidateVpnAccess(id, second.Name)!.UserRevision);
        Assert.NotNull(store.ReadAdmin(adminCookie));
        var singleAtCreation = await Data(await http.PostAsJsonAsync("users",
            request with { Username = "single", AllowMultiLogin = false }));
        Assert.False(singleAtCreation.GetProperty("allowMultiLogin").GetBoolean());
        var listed = (await Data(await http.GetAsync("users"))).GetProperty("items").EnumerateArray().ToArray();
        Assert.True(listed.Single(row => row.GetProperty("username").GetString() == "operator").GetProperty("allowMultiLogin").GetBoolean());
        Assert.False(listed.Single(row => row.GetProperty("id").GetString() == id).GetProperty("allowMultiLogin").GetBoolean());

        // 同次更新真实撤销组成员资格时，设置开关不能使已有授权继续有效。
        var changed = await Data(await http.PutAsJsonAsync(route, single with { AllowMultiLogin = true, GroupIds = [second.Id], Revision = 3 }));
        Assert.True(changed.GetProperty("allowMultiLogin").GetBoolean());
        var access = store.GetActiveAccess([(id, first.Id), (id, second.Id)]);
        Assert.False(access.ContainsKey((id, first.Id)));
        Assert.Equal(changed.GetProperty("revision").GetInt32(), access[(id, second.Id)]);
        Assert.NotEqual(original.UserRevision, access[(id, second.Id)]);
        Assert.Null(store.ReadAdmin(adminCookie));
    }

    [Fact]
    public void RejectedAuditRollsBackMultiLoginAndUserRevision()
    {
        var directory = TemporaryDirectory();
        var store = new VpnStore(directory);
        store.Migrate();
        store.Setup(Setup(Password()));
        var request = new UserRequest("single", "User", true, [], Password(), AllowMultiLogin: false);
        var user = store.SaveUser(null, request, "operator");
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(directory, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var fault = db.CreateCommand();
        fault.CommandText = "CREATE TRIGGER reject_user_update BEFORE INSERT ON audit WHEN NEW.action='user.update' BEGIN SELECT RAISE(ABORT,'fixture'); END";
        fault.ExecuteNonQuery();
        Assert.Throws<SqliteException>(() => store.SaveUser(user.Id,
            request with { Password = null, Revision = user.Revision, AllowMultiLogin = true,
                AllowIntraGroupAccess = false, AllowCrossGroupAccess = false }, "operator"));
        var restored = store.ListUsers().Items.Single(item => item.Id == user.Id);
        Assert.False(restored.AllowMultiLogin);
        Assert.True(restored.AllowIntraGroupAccess);
        Assert.True(restored.AllowCrossGroupAccess);
        Assert.Equal(user.Revision, restored.Revision);
        Assert.DoesNotContain(store.ListAudit().Items, row => row.Action == "user.update");
    }

    [Fact]
    public async Task PeerSettingsSurviveLegacyEditsAndRefreshPerSelectedGroup()
    {
        string directory = TemporaryDirectory(), password = Password();
        await using var app = await App(directory);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var admin = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());

        var store = new VpnStore(directory);
        var first = store.SaveGroup(null, Group(), "operator");
        var second = store.SaveGroup(null, Group() with
            { Name = "other", AddressPool = "10.34.0.0/24", AllowIntraGroupAccess = false }, "operator");
        store.SaveGroup(null, Group() with { Name = "inactive", AddressPool = "10.35.0.0/24", Enabled = false }, "operator");
        var request = new UserRequest("member", "User", true, [first.Id, second.Id], Password());
        var user = await Data(await http.PostAsJsonAsync("users", request));
        Assert.True(user.GetProperty("allowIntraGroupAccess").GetBoolean());
        Assert.True(user.GetProperty("allowCrossGroupAccess").GetBoolean());
        string id = user.GetProperty("id").GetString()!;
        var loginIdentity = store.AuthenticateVpn(request.Username, request.Password!, second.Name)!;
        Assert.False(loginIdentity.Group.AllowIntraGroupAccess);
        Assert.True(loginIdentity.AllowIntraGroupAccess);

        var update = request with { Password = null, Revision = 1, AllowIntraGroupAccess = false, AllowCrossGroupAccess = false };
        var changed = await Data(await http.PutAsJsonAsync("users/" + id, update));
        Assert.False(changed.GetProperty("allowIntraGroupAccess").GetBoolean());
        Assert.False(changed.GetProperty("allowCrossGroupAccess").GetBoolean());
        Assert.Contains(store.ListAudit().Items, a => a.Action == "user.update" &&
            a.Target == $"{id} allowIntraGroupAccess=false allowCrossGroupAccess=false");
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync("users/" + id, update with { AllowCrossGroupAccess = true })).StatusCode);
        await Data(await http.PutAsJsonAsync("users/" + id, request with { Password = null, Revision = 2 }));
        var listed = (await Data(await http.GetAsync("users"))).GetProperty("items").EnumerateArray().Single(u => u.GetProperty("id").GetString() == id);
        Assert.False(listed.GetProperty("allowIntraGroupAccess").GetBoolean());
        Assert.False(listed.GetProperty("allowCrossGroupAccess").GetBoolean());
        var validated = store.ValidateVpnAccess(id, first.Name)!;
        Assert.Equal([second.AddressPool], validated.OtherGroupAddressPools);
        Assert.False(validated.AllowIntraGroupAccess);
        Assert.False(validated.AllowCrossGroupAccess);

        // 同一账号按当前会话选择的组复核；只改互访设置不撤销登录修订。
        var crossOnly = request with { Password = null, Revision = 3, AllowCrossGroupAccess = true };
        await Data(await http.PutAsJsonAsync("users/" + id, crossOnly));
        var access = store.GetActivePeerAccess([(id, first.Id), (id, second.Id)]);
        Assert.Equal(new VpnPeerAccess(loginIdentity.UserRevision, true, false, true), access[(id, first.Id)]);
        Assert.Equal(new VpnPeerAccess(loginIdentity.UserRevision, false, false, true), access[(id, second.Id)]);
    }
}
