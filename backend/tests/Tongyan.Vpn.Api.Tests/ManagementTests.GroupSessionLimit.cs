using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task GroupApiIgnoresLegacyQuotasAndPreservesStoredValues()
    {
        var path = TemporaryDirectory();
        var password = Password();
        await using var app = await App(path);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var identity = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        static void AssertNoQuota(JsonElement obj)
        {
            Assert.DoesNotContain(obj.EnumerateObject(), p =>
                p.Name.Equals("maxSessions", StringComparison.OrdinalIgnoreCase) ||
                p.Name.Equals("maxGroupSessions", StringComparison.OrdinalIgnoreCase));
        }

        var request = Group();
        var created = await Data(await http.PostAsJsonAsync("groups", request));
        AssertNoQuota(created);
        Assert.True(created.GetProperty("allowIntraGroupAccess").GetBoolean());
        var id = created.GetProperty("id").GetString()!;
        var route = "groups/" + id;
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(path, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var query = db.CreateCommand();
        query.Parameters.AddWithValue("$id", long.Parse(id));

        // 模拟升级前保存的自定义值，旧客户端和新版管理台都还能修改该组的有效策略。
        query.CommandText = "UPDATE vpn_groups SET max_sessions=2, max_group_sessions=7 WHERE id=$id";
        Assert.Equal(1, query.ExecuteNonQuery());
        var legacy = JsonSerializer.SerializeToNode(request with { Revision = 1 }, JsonSerializerOptions.Web)!.AsObject();
        legacy["maxSessions"] = 0;
        legacy["maxGroupSessions"] = 999999;
        legacy["sessionTimeoutMinutes"] = 90;
        legacy["allowIntraGroupAccess"] = false;
        var changed = await Data(await http.PutAsJsonAsync(route, legacy));
        Assert.Equal(90, changed.GetProperty("sessionTimeoutMinutes").GetInt32());
        AssertNoQuota(changed);
        var current = await Data(await http.PutAsJsonAsync(route, request with { Revision = 2 }));
        Assert.False(current.GetProperty("allowIntraGroupAccess").GetBoolean());
        AssertNoQuota(current);
        Assert.Equal(3, current.GetProperty("revision").GetInt32());
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(route, legacy)).StatusCode);

        query.CommandText = "SELECT max_sessions, max_group_sessions FROM vpn_groups WHERE id=$id";
        using (var row = query.ExecuteReader())
        {
            Assert.True(row.Read());
            Assert.Equal(2, row.GetInt32(0));
            Assert.Equal(7, row.GetInt32(1));
        }
        query.CommandText = "SELECT snapshot FROM policy_versions WHERE group_id=$id ORDER BY revision";
        using (var snapshots = query.ExecuteReader())
        {
            int revisions = 0;
            while (snapshots.Read())
            {
                using var document = JsonDocument.Parse(snapshots.GetString(0));
                AssertNoQuota(document.RootElement);
                Assert.Equal(revisions == 0, document.RootElement.GetProperty("AllowIntraGroupAccess").GetBoolean());
                revisions++;
            }
            Assert.Equal(3, revisions);
        }

        legacy["name"] = "legacy-client-group";
        legacy["addressPool"] = "10.34.0.0/24";
        legacy["revision"] = 0;
        var second = await Data(await http.PostAsJsonAsync("groups", legacy));
        AssertNoQuota(second);
        Assert.False(second.GetProperty("allowIntraGroupAccess").GetBoolean());
        var listed = (await Data(await http.GetAsync("groups"))).GetProperty("items").EnumerateArray().ToArray();
        Assert.Equal(2, listed.Length);
        Assert.All(listed, AssertNoQuota);
        Assert.All(listed, item => Assert.False(item.GetProperty("allowIntraGroupAccess").GetBoolean()));
    }
}
