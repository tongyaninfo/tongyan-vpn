using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public async Task WelcomeBannerIsBoundToTheSelectedGroupAndLegacyUpdatesPreserveIt()
    {
        string path = TemporaryDirectory(), password = Password();
        await using var app = await App(path);
        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        await Data(await client.PostAsJsonAsync("setup", Setup(password)));
        using var login = await client.PostAsJsonAsync("auth/login", new LoginRequest("operator", password));
        var admin = await Data(login);
        client.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        client.DefaultRequestHeaders.Add("X-CSRF-Token", admin.GetProperty("csrfToken").GetString());

        const string expected = "  欢迎 <研发> & 团队\n第二行\n第三行  ";
        var request = Group() with { WelcomeBanner = "  欢迎 <研发> & 团队\r\n第二行\r第三行  " };
        var first = await Data(await client.PostAsJsonAsync("groups", request));
        var second = await Data(await client.PostAsJsonAsync("groups", Group() with { Name = "第二组", AddressPool = "10.34.0.0/24" }));
        var firstId = first.GetProperty("id").GetString()!;
        var secondId = second.GetProperty("id").GetString()!;
        Assert.Equal(expected, first.GetProperty("welcomeBanner").GetString());
        Assert.Equal("", second.GetProperty("welcomeBanner").GetString());

        var store = new VpnStore(path);
        var secret = Password();
        var member = store.SaveUser(null, new("member", "User", true, [firstId, secondId], secret), "operator");
        Assert.Equal(expected, store.AuthenticateVpn("member", secret, request.Name)!.Group.WelcomeBanner);
        Assert.Equal("", store.AuthenticateVpn("member", secret, "第二组")!.Group.WelcomeBanner);

        // 真实 JSON 绑定必须区分旧管理台未提交字段和新管理台显式清除。
        var edit = JsonSerializer.SerializeToNode(Group() with { Revision = 1 }, JsonSerializerOptions.Web)!.AsObject();
        Assert.False(edit.ContainsKey("welcomeBanner"));
        var updated = await Data(await client.PutAsJsonAsync("groups/" + firstId, edit));
        Assert.Equal(expected, updated.GetProperty("welcomeBanner").GetString());
        edit["revision"] = updated.GetProperty("revision").GetInt32();
        edit["welcomeBanner"] = null;
        var cleared = await Data(await client.PutAsJsonAsync("groups/" + firstId, edit));
        Assert.Equal("", cleared.GetProperty("welcomeBanner").GetString());
        Assert.Equal("", store.ValidateVpnAccess(member.Id, request.Name)!.Group.WelcomeBanner);
    }

    [Fact]
    public void WelcomeBannerValidationUsesXmlCharactersAndCountsUnicodeCodePoints()
    {
        var store = new VpnStore(TemporaryDirectory());
        store.Migrate();
        store.Setup(Setup(Password()));
        string limit = string.Concat(Enumerable.Repeat("👋", 496));
        var group = store.SaveGroup(null, Group() with { WelcomeBanner = limit }, "operator");
        Assert.Equal(limit, group.WelcomeBanner);
        foreach (var invalid in new[] { limit + "a", "a\0b", "\ud800", "\uffff" })
        {
            var fault = Assert.Throws<StoreFault>(() => store.SaveGroup(group.Id,
                Group() with { Revision = group.Revision, WelcomeBanner = invalid }, "operator"));
            Assert.Equal(400, fault.Status);
        }
        foreach (var clear in new[] { "", " \t\r\n　" })
        {
            group = store.SaveGroup(group.Id, Group() with { Revision = group.Revision, WelcomeBanner = clear }, "operator");
            Assert.Equal("", group.WelcomeBanner);
        }
    }
}
