using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Theory]
    [InlineData("Äabcdef١•", PasswordPolicyViolation.None)]
    [InlineData("Äabcdef١ ", PasswordPolicyViolation.Symbol)]
    [InlineData("Äabcdef١", PasswordPolicyViolation.Length | PasswordPolicyViolation.Symbol)]
    [InlineData("äabcdef١•", PasswordPolicyViolation.Uppercase)]
    [InlineData("ÄABCDEFG١•", PasswordPolicyViolation.Lowercase)]
    [InlineData("Äabcdef²•", PasswordPolicyViolation.Digit)]
    public void PasswordPolicyClassifiesUnicodeAndDoesNotTreatWhitespaceAsSymbol(string password, PasswordPolicyViolation expected)
    {
        var policy = new PasswordPolicy(9, true, true, true, true, 1);
        Assert.Equal(expected, PasswordPolicyValidation.GetViolations(password, policy));
        Assert.Equal(PasswordPolicyViolation.Length,
            PasswordPolicyValidation.GetViolations(string.Concat(Enumerable.Repeat("🔑", 65)), policy));
    }

    [Fact]
    public async Task PasswordPolicyRequiresAdminAndAppliesOnlyToNewPasswords()
    {
        string directory = TemporaryDirectory();
        try { await VerifyPasswordPolicyAsync(directory); }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task PasswordPolicySavesSevenExactlyAndUsesItForCreationAndReset()
    {
        await using var app = await App(TemporaryDirectory());
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        string administratorPassword = Password();
        await Data(await http.PostAsJsonAsync("setup", Setup(administratorPassword)));
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", administratorPassword));
        var identity = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        const string route = "settings/password-policy";
        var policy = PasswordPolicy.Default with { MinimumLength = 7 };
        var saved = (await Data(await http.PutAsJsonAsync(route, policy))).Deserialize<PasswordPolicy>(JsonSerializerOptions.Web);
        var read = (await Data(await http.GetAsync(route))).Deserialize<PasswordPolicy>(JsonSerializerOptions.Web);
        Assert.Equal(policy with { Revision = policy.Revision + 1 }, saved);
        Assert.Equal(saved, read);

        // 同样的账号资料只改变密码长度，用 API 验证不存在隐藏的九字符下限。
        var member = new UserRequest("policy-boundary", "Admin", true, [], "Abc123");
        async Task RequirePolicyFailure(HttpResponseMessage response)
        {
            using (response)
            {
                Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
                Assert.Equal("PASSWORD_POLICY_VIOLATION", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
            }
        }
        await RequirePolicyFailure(await http.PostAsJsonAsync("users", member));
        var user = (await Data(await http.PostAsJsonAsync("users", member with { Password = "Abc123!" })))
            .Deserialize<UserInfo>(JsonSerializerOptions.Web)!;
        string userRoute = "users/" + user.Id;
        var reset = member with { Revision = user.Revision, Confirmed = true, Reason = "合成长度边界验证" };
        await RequirePolicyFailure(await http.PutAsJsonAsync(userRoute, reset));
        await Data(await http.PutAsJsonAsync(userRoute, reset with { Password = "Xyz456!" }));

        using var another = app.GetTestClient();
        another.BaseAddress = http.BaseAddress;
        using var shorterLogin = await another.PostAsJsonAsync("auth/login", new LoginRequest(member.Username, "Xyz456!"));
        Assert.Equal(HttpStatusCode.OK, shorterLogin.StatusCode);
    }

    private static async Task VerifyPasswordPolicyAsync(string directory)
    {
        await using var app = await App(directory);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri("https://localhost/api/admin/v1/");
        // 使用仅小写十六进制的合成口令，覆盖策略收紧后的已有管理员登录。
        string original = Password().ToLowerInvariant(), strong = "Aa1!" + Password();
        await Data(await http.PostAsJsonAsync("setup", Setup(original)));
        const string route = "settings/password-policy";
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync(route)).StatusCode);
        using var login = await http.PostAsJsonAsync("auth/login", new LoginRequest("operator", original));
        var identity = await Data(login);
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);

        var initial = (await Data(await http.GetAsync(route))).Deserialize<PasswordPolicy>(JsonSerializerOptions.Web)!;
        Assert.Equal(PasswordPolicy.Default, initial);
        var strict = new PasswordPolicy(16, true, true, true, true, initial.Revision);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsJsonAsync(route, strict)).StatusCode);
        http.DefaultRequestHeaders.Add("X-CSRF-Token", identity.GetProperty("csrfToken").GetString());

        var create = new UserRequest("policy-member", "User", true, [], original);
        var member = (await Data(await http.PostAsJsonAsync("users", create))).Deserialize<UserInfo>(JsonSerializerOptions.Web)!;
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(route, strict with { MinimumLength = 0 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(route, strict with { MinimumLength = 129 })).StatusCode);
        var saved = (await Data(await http.PutAsJsonAsync(route, strict))).Deserialize<PasswordPolicy>(JsonSerializerOptions.Web)!;
        Assert.Equal(strict with { Revision = initial.Revision + 1 }, saved);
        Assert.Equal(HttpStatusCode.Conflict, (await http.PutAsJsonAsync(route, strict)).StatusCode);

        var deniedCreate = await http.PostAsJsonAsync("users", create with { Username = "weak-create" });
        Assert.Equal(HttpStatusCode.BadRequest, deniedCreate.StatusCode);
        Assert.Equal("PASSWORD_POLICY_VIOLATION", (await deniedCreate.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        Assert.DoesNotContain(original, await deniedCreate.Content.ReadAsStringAsync());

        string userRoute = "users/" + member.Id;
        var edit = create with { Username = "policy-edited", Password = null, Revision = member.Revision };
        var edited = (await Data(await http.PutAsJsonAsync(userRoute, edit))).Deserialize<UserInfo>(JsonSerializerOptions.Web)!;
        Assert.Equal(edit.Username, edited.Username);
        var reset = edit with { Password = original, Confirmed = true, Reason = "策略验收", Revision = edited.Revision };
        var deniedReset = await http.PutAsJsonAsync(userRoute, reset);
        Assert.Equal(HttpStatusCode.BadRequest, deniedReset.StatusCode);
        Assert.Equal("PASSWORD_POLICY_VIOLATION", (await deniedReset.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(userRoute, reset with { Password = strong, Confirmed = false })).StatusCode);
        await Data(await http.PutAsJsonAsync(userRoute, reset with { Password = strong }));
        await Data(await http.PostAsJsonAsync("users", create with { Username = "strong-create", Password = strong }));

        using var another = app.GetTestClient();
        another.BaseAddress = http.BaseAddress;
        Assert.Equal(HttpStatusCode.OK, (await another.PostAsJsonAsync("auth/login", new LoginRequest("operator", original))).StatusCode);
        var audits = app.Services.GetRequiredService<VpnStore>().ListAudit().Items;
        Assert.Single(audits, row => row.Action == "security.password_policy.update" && row.Actor == "operator");
        Assert.Single(audits, row => row.Action == "user.reset-password");
        Assert.DoesNotContain(audits, row => row.Target.Contains(original, StringComparison.Ordinal) || row.Target.Contains(strong, StringComparison.Ordinal));
    }
}
