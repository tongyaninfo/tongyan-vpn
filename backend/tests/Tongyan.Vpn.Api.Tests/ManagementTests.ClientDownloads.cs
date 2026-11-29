using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    private static MultipartFormDataContent UploadForm(ClientDownloadSettings settings, string name, byte[] bytes)
    {
        var form = new MultipartFormDataContent();
        form.Add(new StringContent(JsonSerializer.Serialize(settings, JsonSerializerOptions.Web)), "settings");
        form.Add(new ByteArrayContent(bytes), "file", name);
        return form;
    }

    [Fact]
    public async Task ClientDownloadMultipartRequiresAdminAndCommitsOnlyCompleteFiles()
    {
        const string route = "settings/client-downloads", name = "安装包 #1.msi";
        var directory = TemporaryDirectory();
        await using var app = await App(directory);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        var store = new VpnStore(directory);
        var initial = store.GetClientDownloads();
        var change = initial with { Items = [new("windows", "x86", name, "", true, Local: true)] };
        // 真实请求超过常规管理端的 256 KiB 上限，内容包含零字节。
        var bytes = new byte[300 * 1024];
        Random.Shared.NextBytes(bytes);
        using var upload = UploadForm(change, name, bytes);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.PutAsync(route, upload)).StatusCode);
        var csrf = await SignInSyslogAdministrator(http, password);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsync(route, upload)).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);

        using var extra = UploadForm(change, name, bytes);
        extra.Add(new StringContent("extra"), "unexpected");
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsync(route, extra)).StatusCode);
        using var empty = UploadForm(change, name, []);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsync(route, empty)).StatusCode);
        using var mismatched = UploadForm(change, "other.msi", bytes);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsync(route, mismatched)).StatusCode);
        using var oversized = UploadForm(change, name, bytes);
        oversized.Headers.ContentLength = ClientDownloadSettings.MaxFileBytes + 1024L * 1024;
        var tooLarge = await http.PutAsync(route, oversized);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooLarge.StatusCode);
        Assert.Equal("CLIENT_FILE_TOO_LARGE", (await tooLarge.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        using var incomplete = new ByteArrayContent((await upload.ReadAsByteArrayAsync())[..^12]);
        incomplete.Headers.ContentType = upload.Headers.ContentType;
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsync(route, incomplete)).StatusCode);
        Assert.Null(store.OpenClientDownload(name));
        Assert.Equal(initial.Revision, store.GetClientDownloads().Revision);

        var saved = (await Data(await http.PutAsync(route, upload))).Deserialize<ClientDownloadSettings>(JsonSerializerOptions.Web)!;
        Assert.Equal("https://vpn.example.test:1443/sharefile/" + Uri.EscapeDataString(name), Assert.Single(saved.Items).Url);
        using var file = store.OpenClientDownload(name);
        using var readBack = new MemoryStream();
        await file!.CopyToAsync(readBack);
        Assert.Equal(bytes, readBack.ToArray());
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsync(route, upload)).StatusCode);
        await Data(await http.PutAsJsonAsync(route, saved with { Items = [saved.Items[0] with { Enabled = false }] }));
        Assert.Null(store.OpenClientDownload(name));
    }

    [Fact]
    public async Task ClientDownloadSettingsRequireAdminCsrfAndRevisionAndSupportExtraPackages()
    {
        const string route = "settings/client-downloads";
        var path = TemporaryDirectory();
        await using var app = await App(path);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        var password = Password();
        await Data(await http.PostAsJsonAsync("setup", Setup(password)));
        var defaults = ClientDownloadDefaults.Create();
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(route)).StatusCode);
        var csrf = await SignInSyslogAdministrator(http, password);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsJsonAsync(route, defaults)).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", csrf);
        var current = (await Data(await http.GetAsync(route))).Deserialize<ClientDownloadSettings>(JsonSerializerOptions.Web)!;
        var names = new[] { "cisco-secure-client-win.msi", "cisco-secure-client-win-arm64-5.0.01242.msi",
            "cisco-secure-client-macos.dmg", "CiscoSecureClientAnyConnect.apk" };
        Assert.Equal(names, current.Items.Select(item => item.FileName));
        Assert.All(current.Items, item =>
            Assert.Equal("https://pub-c90d9c1d86a84463851ab6b8a65a1d87.r2.dev/" + item.FileName, item.Url));
        var extra = new ClientDownloadItem("linux", "x86", "vpn client.run", "https://cdn.example.test/vpn%20client.run?tag=stable", true);
        var edit = new ClientDownloadSettings(current.Revision, [..current.Items.Skip(1), current.Items[0] with { Enabled = false }, extra]);
        var saved = (await Data(await http.PutAsJsonAsync(route, edit))).Deserialize<ClientDownloadSettings>(JsonSerializerOptions.Web)!;
        Assert.Equal(current.Revision + 1, saved.Revision);
        Assert.Equal(edit.Items, saved.Items);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(route, edit)).StatusCode);
        var store = new VpnStore(path);
        Assert.Equal(saved.Revision, (await Data(await http.PutAsJsonAsync(route, saved))).GetProperty("revision").GetInt32());
        Assert.Single(store.ListAudit().Items, row => row.Action == "client.downloads.update");
        var previous = Assert.Single(saved.Items, item => !item.Enabled);
        var replacement = previous with { FileName = "new.msi", Url = "https://cdn.example.test/new.msi", Enabled = true };
        var archived = previous with { FileName = "archived.msi", Url = "https://cdn.example.test/archived.msi" };
        var versions = saved with { Items = [..saved.Items, replacement, archived] };
        var published = (await Data(await http.PutAsJsonAsync(route, versions))).Deserialize<ClientDownloadSettings>(JsonSerializerOptions.Web)!;
        Assert.Equal(saved.Revision + 1, published.Revision);
        Assert.Equal(versions.Items, published.Items);

        // 新版本仍启用时，重新启用旧版本必须整单失败，清单和修订号均保留。
        var duplicate = published with { Items = published.Items.Select(item => item == previous ? item with { Enabled = true } : item).ToArray() };
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(route, duplicate)).StatusCode);
        var unchanged = store.GetClientDownloads();
        Assert.Equal(published.Revision, unchanged.Revision);
        Assert.Equal(published.Items, unchanged.Items);

        var switched = published with { Items = [previous with { Enabled = true }, replacement with { Enabled = false },
            archived with { FileName = "older.msi" }] };
        var restored = (await Data(await http.PutAsJsonAsync(route, switched))).Deserialize<ClientDownloadSettings>(JsonSerializerOptions.Web)!;
        Assert.Equal(switched.Items, restored.Items);
        var emptied = await Data(await http.PutAsJsonAsync(route, restored with { Items = [] }));
        Assert.Equal(0, emptied.GetProperty("items").GetArrayLength());
        Assert.Empty(new VpnStore(path).GetClientDownloads().Items);
    }

    [Fact]
    public void ClientDownloadValidationAndAuditFailureLeaveOldCatalogIntact()
    {
        var directory = TemporaryDirectory();
        var store = new VpnStore(directory);
        store.Migrate();
        string password = Password();
        store.Setup(Setup(password));
        var cookie = store.LoginAdmin("operator", password, "192.0.2.1")!.Cookie;
        var saved = store.GetClientDownloads();
        var item = saved.Items[0];
        var invalid = new[] {
            item with { Os = "ios" }, item with { Architecture = "bogus" },
            item with { FileName = "../download.msi" }, item with { FileName = "x\r\ny" },
            item with { Url = "http://cdn.example.test/a" }, item with { Url = "//cdn.example.test/a" },
            item with { Url = "https://other@cdn.example.test/a" }, item with { Url = "https://@cdn.example.test/a" },
            item with { Url = "https://cdn.example.test/\\bad" }
        };
        foreach (var row in invalid)
            Assert.Equal(400, Assert.Throws<StoreFault>(() =>
                store.SaveClientDownloads(saved with { Items = [row] }, "operator", cookie)).Status);
        Assert.Equal(400, Assert.Throws<StoreFault>(() =>
            store.SaveClientDownloads(saved with { Items = [item, item with { FileName = "other.msi" }] }, "operator", cookie)).Status);
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(directory, "vpn.sqlite3"), Pooling = false }.ToString());
        db.Open();
        using var fault = db.CreateCommand();
        fault.CommandText = """
            CREATE TRIGGER reject_catalog_update BEFORE INSERT ON audit WHEN NEW.action='client.downloads.update'
            BEGIN SELECT RAISE(ABORT,'fixture'); END;
            """;
        fault.ExecuteNonQuery();
        Assert.Throws<SqliteException>(() => store.SaveClientDownloads(saved with { Items = [] }, "operator", cookie));
        var unchanged = store.GetClientDownloads();
        Assert.Equal(saved.Revision, unchanged.Revision);
        Assert.Equal(saved.Items, unchanged.Items);
    }
}
