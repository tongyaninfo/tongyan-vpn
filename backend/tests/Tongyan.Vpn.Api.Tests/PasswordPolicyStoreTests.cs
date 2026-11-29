using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class PasswordPolicyStoreTests
{
    private const string Actor = "policy-operator";
    private const string ExistingPassword = "012345678";
    private readonly VpnStore store = new(Directory.CreateTempSubdirectory("vpn-password-policy-").FullName);

    private string ConfigureAdmin()
    {
        store.Migrate();
        store.Setup(new("Policy fixture", 443, Actor, ExistingPassword));
        return store.LoginAdmin(Actor, ExistingPassword, "local")!.Cookie;
    }

    [Fact]
    public void CommittedPolicyAppliesToNewPasswordsAndGrandfathersExistingOnes()
    {
        var cookie = ConfigureAdmin();
        Assert.Equal(PasswordPolicy.Default, store.GetPasswordPolicy());
        var create = new UserRequest("legacy-member", "Admin", true, [], ExistingPassword);
        var member = store.SaveUser(null, create, Actor, cookie);
        var firstLogin = store.LoginAdmin(member.Username, ExistingPassword, "192.0.2.25")!;
        var strict = store.SavePasswordPolicy(new(12, true, true, true, true, 1), Actor, cookie);
        Assert.Equal(2, strict.Revision);
        Assert.Equal(strict, new VpnStore(store.DataDirectory).GetPasswordPolicy());

        var weak = create with { Username = "new-member" };
        Assert.Equal("PASSWORD_POLICY_VIOLATION", Assert.Throws<StoreFault>(() => store.SaveUser(null, weak, Actor, cookie)).Code);
        Assert.Equal("PASSWORD_POLICY_VIOLATION",
            Assert.Throws<StoreFault>(() => store.SaveUser(null, weak with { Password = "Short!1" }, Actor, cookie)).Code);
        Assert.DoesNotContain(store.ListUsers().Items, row => row.Username == weak.Username);
        Assert.NotNull(store.ReadAdmin(firstLogin.Cookie));
        Assert.NotNull(store.LoginAdmin(Actor, ExistingPassword, "192.0.2.26"));

        var profile = create with { Password = null, Revision = member.Revision, Email = "fixture@example.test" };
        var edited = store.SaveUser(member.Id, profile, Actor, cookie);
        Assert.NotNull(store.LoginAdmin(member.Username, ExistingPassword, "192.0.2.25"));
        Assert.NotNull(store.ReadAdmin(firstLogin.Cookie));
        var reset = profile with { Password = "Lowercase01 ", Revision = edited.Revision, Confirmed = true, Reason = "Synthetic reset" };
        Assert.Equal("PASSWORD_POLICY_VIOLATION", Assert.Throws<StoreFault>(() => store.SaveUser(member.Id, reset, Actor, cookie)).Code);
        Assert.NotNull(store.ReadAdmin(firstLogin.Cookie));

        // Unicode 数字与标点可满足对应分类，补充平面字符按码点计入长度。
        const string replacement = "Aé١－𠮷bcdefgh";
        store.SaveUser(member.Id, reset with { Password = replacement }, Actor, cookie);
        Assert.Null(store.ReadAdmin(firstLogin.Cookie));
        Assert.NotNull(store.LoginAdmin(member.Username, replacement, "192.0.2.25"));
        Assert.All(store.ListAudit().Items, row => Assert.DoesNotContain(replacement, row.Target));
    }

    [Fact]
    public void SevenCharacterPasswordsWorkAndTheTechnicalMinimumIsOne()
    {
        var cookie = ConfigureAdmin();
        var seven = store.SavePasswordPolicy(new(7, true, true, true, true, 1), Actor, cookie);
        Assert.Equal(seven, new VpnStore(store.DataDirectory).GetPasswordPolicy());
        const string valid = "Aé١－abc";
        var request = new UserRequest("short-member", "Admin", true, [], valid);
        Assert.Equal("PASSWORD_POLICY_VIOLATION", Assert.Throws<StoreFault>(() =>
            store.SaveUser(null, request with { Password = "Aé١－ab" }, Actor, cookie)).Code);
        Assert.Equal("PASSWORD_POLICY_VIOLATION", Assert.Throws<StoreFault>(() =>
            store.SaveUser(null, request with { Password = null }, Actor, cookie)).Code);
        var user = store.SaveUser(null, request, Actor, cookie);
        var firstSession = store.LoginAdmin(user.Username, valid, "192.0.2.25")!;
        const string replacement = "Bö٢！def";
        var reset = request with { Password = replacement, Revision = user.Revision, Confirmed = true, Reason = "Synthetic reset" };
        store.SaveUser(user.Id, reset, Actor, cookie);
        Assert.Null(store.ReadAdmin(firstSession.Cookie));
        Assert.NotNull(store.LoginAdmin(user.Username, replacement, "192.0.2.25"));

        var one = store.SavePasswordPolicy(PasswordPolicy.Default with { MinimumLength = 1, Revision = seven.Revision }, Actor, cookie);
        Assert.Equal(1, one.MinimumLength);
        var single = request with { Username = "single-character-member", Password = "" };
        Assert.Equal("PASSWORD_POLICY_VIOLATION", Assert.Throws<StoreFault>(() =>
            store.SaveUser(null, single, Actor, cookie)).Code);
        store.SaveUser(null, single with { Password = "x" }, Actor, cookie);
        Assert.NotNull(store.LoginAdmin(single.Username, "x", "192.0.2.26"));
    }

    [Fact]
    public void PolicyWriteChecksRevisionAndAuthorizationAndRollsBackWithoutAudit()
    {
        var cookie = ConfigureAdmin();
        const string action = "security.password_policy.update";
        var initial = store.GetPasswordPolicy();
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SavePasswordPolicy(initial with { MinimumLength = 0 }, Actor, cookie)).Status);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SavePasswordPolicy(initial with { MinimumLength = 129 }, Actor, cookie)).Status);
        Assert.Equal(403, Assert.Throws<StoreFault>(() => store.SavePasswordPolicy(initial with { MinimumLength = 12 }, Actor, "invalid-cookie")).Status);
        var saved = store.SavePasswordPolicy(initial with { MinimumLength = 12 }, Actor, cookie);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SavePasswordPolicy(initial with { MinimumLength = 14 }, Actor, cookie)).Status);
        Assert.Equal(saved, store.SavePasswordPolicy(saved, Actor, cookie));
        var audit = Assert.Single(store.ListAudit().Items, row => row.Action == action);
        Assert.Equal(Actor, audit.Actor);
        Assert.Contains("revision=2", audit.Target);

        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(store.DataDirectory, "vpn.sqlite3"),
            Pooling = false
        }.ToString());
        db.Open();
        using var command = db.CreateCommand();
        command.CommandText = """
            CREATE TRIGGER reject_password_policy_audit BEFORE INSERT ON audit WHEN NEW.action='security.password_policy.update'
            BEGIN SELECT RAISE(ABORT,'fixture'); END
            """;
        command.ExecuteNonQuery();
        Assert.Throws<SqliteException>(() => store.SavePasswordPolicy(saved with { MinimumLength = 16 }, Actor, cookie));
        Assert.Equal(saved, store.GetPasswordPolicy());
        Assert.Single(store.ListAudit().Items, row => row.Action == action);
    }
}
