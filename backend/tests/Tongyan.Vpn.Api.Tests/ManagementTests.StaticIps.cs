using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task StaticIpManagementFiltersRebasesAndImportsAtomically()
    {
        string path = TemporaryDirectory(), password = Password();
        await using var app = await App(path);
        var store = new VpnStore(path);
        store.Setup(Setup(password));
        var request = Group() with { AddressPool = "192.168.98.0/24", Name = "=研发,\"一组\"" };
        var group = store.SaveGroup(null, request, "operator");
        var user = store.SaveUser(null, new("-tester", "User", true, [group.Id], Password()), "operator");
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("static-ips/export")).StatusCode);
        var login = store.LoginAdmin("operator", password, "local")!;
        http.DefaultRequestHeaders.Add("Cookie", "__Host-tongyan-admin=" + login.Cookie);
        var binding = new StaticIpRequest(user.Id, group.Id, "192.168.98.42");
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PostAsJsonAsync("static-ips", binding)).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", login.Identity.CsrfToken);

        var users = await Data(await http.GetAsync("static-ips/users?groupId=" + group.Id + "&search=test"));
        Assert.Equal(user.Id, Assert.Single(users.GetProperty("items").EnumerateArray()).GetProperty("id").GetString());
        var groups = await Data(await http.GetAsync("static-ips/groups?userId=" + user.Id));
        Assert.Equal(request.AddressPool, Assert.Single(groups.GetProperty("items").EnumerateArray()).GetProperty("addressPool").GetString());
        Assert.Equal(HttpStatusCode.BadRequest,
            (await http.PostAsJsonAsync("static-ips", binding with { Address = "192.168.98.1" })).StatusCode);
        var created = await Data(await http.PostAsJsonAsync("static-ips", binding));
        Assert.True(created.GetProperty("revision").GetInt32() > 0);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync("static-ips", binding)).StatusCode);

        await Data(await http.PutAsJsonAsync("groups/" + group.Id,
            request with { AddressPool = "192.168.16.0", Revision = group.Revision }));
        var found = await Data(await http.GetAsync("static-ips?groupId=" + group.Id + "&search=192.168.16."));
        var row = Assert.Single(found.GetProperty("items").EnumerateArray());
        Assert.Equal("192.168.16.42", row.GetProperty("address").GetString());
        var old = await Data(await http.GetAsync("static-ips?search=192.168.98."));
        Assert.Equal(0, old.GetProperty("total").GetInt32());

        var file = await http.GetAsync("static-ips/export?search=test");
        file.EnsureSuccessStatusCode();
        var bytes = await file.Content.ReadAsByteArrayAsync();
        Assert.StartsWith("\uFEFFusername,group,ip\r\n", Encoding.UTF8.GetString(bytes));
        Assert.Contains("\"'-tester\",\"'=研发,\"\"一组\"\"\",192.168.16.42", Encoding.UTF8.GetString(bytes));
        string key = $"static-ips/{user.Id}/{group.Id}?revision={row.GetProperty("revision").GetInt32()}";
        await Data(await http.DeleteAsync(key));
        var upload = await Data(await http.PostAsync("static-ips/import", new ByteArrayContent(bytes)));
        Assert.Equal(1, upload.GetProperty("count").GetInt32());

        // 有效的第一行和不存在的账号必须一起回滚，行号包含表头和空行。
        var invalid = Encoding.UTF8.GetString(bytes).Replace("192.168.16.42", "192.168.16.67") +
            "\r\nunknown,unknown,192.168.16.88\r\n";
        var failure = await http.PostAsync("static-ips/import", new StringContent(invalid, Encoding.UTF8, "text/csv"));
        Assert.False(failure.IsSuccessStatusCode);
        Assert.Contains("4", (await failure.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("message").GetString());
        var remaining = await Data(await http.GetAsync("static-ips?search=test"));
        Assert.Equal("192.168.16.42", Assert.Single(remaining.GetProperty("items").EnumerateArray()).GetProperty("address").GetString());
        var oversized = await http.PostAsync("static-ips/import", new ByteArrayContent(new byte[StaticIpCsv.MaxBytes + 1]));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, oversized.StatusCode);
    }

    [Theory]
    [InlineData("account,group,ip\nx,y,192.0.2.4")]
    [InlineData("username,group,ip\nx,\"unterminated,192.0.2.4")]
    [InlineData("username,group,ip\nx,y,192.0.2.4,surplus")]
    [InlineData("username,group,ip\n")]
    public async Task CsvRejectsInvalidStructure(string csv)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(csv));
        Assert.Equal(400, (await Assert.ThrowsAsync<StoreFault>(() => StaticIpCsv.ReadAsync(input, default))).Status);
    }
}
