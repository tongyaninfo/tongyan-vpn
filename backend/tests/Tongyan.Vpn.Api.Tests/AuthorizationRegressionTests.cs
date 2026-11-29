using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed class AuthorizationRegressionTests
{
    private static string Password() => Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    private static VpnStore NewStore()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("tongyan-vpn-test-").FullName);
        store.Migrate();
        return store;
    }

    [Fact]
    public void SetupCreateAndResetAcceptNineCharacterPasswords()
    {
        var store = NewStore();
        char digit = (char)('0' + RandomNumberGenerator.GetInt32(10));
        var minimum = new string(digit, 9);
        var maximum = new string(digit, 128);
        var setup = new SetupRequest("接入", 443, "owner", minimum);

        // 补充平面字符占两个 UTF-16 单元，八个实际字符仍不满足九位策略。
        string[] invalid = [minimum[..8], string.Concat(Enumerable.Repeat("𠮷", 8)), maximum + digit];
        foreach (var value in invalid)
            Assert.Equal(400, Assert.Throws<StoreFault>(() => store.Setup(setup with { Password = value })).Status);
        store.Setup(setup);
        Assert.NotNull(store.LoginAdmin("owner", minimum, "192.0.2.1"));

        var create = new UserRequest("manager", "Admin", true, [], minimum);
        foreach (var value in invalid)
            Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveUser(null, create with { Password = value }, "owner")).Status);
        var user = store.SaveUser(null, create, "owner");
        var reset = create with { Reason = "策略边界测试", Confirmed = true, Revision = user.Revision };
        foreach (var value in invalid)
            Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveUser(user.Id, reset with { Password = value }, "owner")).Status);
        Assert.NotNull(store.LoginAdmin(user.Username, minimum, "192.0.2.1"));

        var changed = store.SaveUser(user.Id, reset with { Password = maximum }, "owner");
        Assert.NotNull(store.LoginAdmin(user.Username, maximum, "192.0.2.1"));
        store.SaveUser(user.Id, reset with { Password = minimum, Revision = changed.Revision }, "owner");
        Assert.NotNull(store.LoginAdmin(user.Username, minimum, "192.0.2.1"));
    }

    [Fact]
    public void InvalidOrOverlappingGroupPoliciesRollbackCompletely()
    {
        var store = NewStore();
        store.Setup(new("接入", 443, "admin", Password()));
        var request = new GroupRequest("dev", "10.12.0.0/24", [], [], [], 5, false, 1300, true);
        var first = store.SaveGroup(null, request, "admin");
        foreach (string pool in new[] { "10.12.0.0/24", "10.12.0.128/25", "10.12.0.0/22" })
            Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SaveGroup(null, request with { Name = "qa", AddressPool = pool }, "admin")).Status);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveGroup(first.Id, request with { AllowedNetworks = ["10.0.0.1/24"], Revision = 1 }, "admin")).Status);
        Assert.Equal(1, store.ListGroups().Items.Single().Revision);
        var update = store.SaveGroup(first.Id, request with { Revision = 1, FullTunnel = true }, "admin");
        Assert.Equal(2, update.Revision);
        Assert.Equal(["0.0.0.0/0"], update.AllowedNetworks);
    }
    [Fact]
    public void RoleRevocationAndPasswordChangesInvalidateExistingSessions()
    {
        var store = NewStore();
        var secret = Password();
        store.Setup(new("接入", 443, "owner", secret));
        var password = Password();
        var request = new UserRequest("manager", "Admin", true, [], password);
        var user = store.SaveUser(null, request, "owner");
        var first = store.LoginAdmin(user.Username, password, "192.0.2.1")!;
        var changedPassword = Password();
        var changed = store.SaveUser(user.Id, request with { Revision = user.Revision, Password = changedPassword, Confirmed = true, Reason = "测试轮换" }, "owner");
        Assert.Null(store.ReadAdmin(first.Cookie));
        var settings = new SettingsRequest("失效管理会话", 1443, 1);
        Assert.Equal(403, Assert.Throws<StoreFault>(() => store.UpdateSettings(settings, "manager", first.Cookie)).Status);
        var second = store.LoginAdmin(user.Username, changedPassword, "192.0.2.1")!;
        store.SaveUser(user.Id, request with { Role = "User", Revision = changed.Revision, Password = null }, "owner");
        Assert.Null(store.ReadAdmin(second.Cookie));
        Assert.Null(store.LoginAdmin(user.Username, changedPassword, "192.0.2.1"));
    }
    [Fact]
    public void RateLimitSurvivesProcessRestart()
    {
        var store = NewStore();
        var secret = Password();
        store.Setup(new("接入", 443, "owner", secret));
        for (int i = 0; i < 8; i++) Assert.Null(store.LoginAdmin("owner", "synthetic-invalid", "192.0.2.1"));
        var reopened = new VpnStore(store.DataDirectory);
        Assert.Equal(429, Assert.Throws<StoreFault>(() => reopened.LoginAdmin("owner", secret, "192.0.2.2")).Status);
        Assert.Single(store.ListAudit().Items, x => x.Action == "auth.lock");
        store.PruneExpired(DateTimeOffset.UtcNow.AddMinutes(16), 90, 180);
        Assert.Single(store.ListAudit().Items, x => x.Action == "auth.unlock.expired");
        Assert.NotNull(reopened.LoginAdmin("owner", secret, "192.0.2.2"));
    }
    [Fact]
    public void ImportedCertificatePreservesIntermediateChain()
    {
        using var rootKey = RSA.Create(2048); using var intermediateKey = RSA.Create(2048); using var leafKey = RSA.Create(2048);
        static CertificateRequest Request(string name, RSA key, bool ca)
        {
            var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(ca ? X509KeyUsageFlags.KeyCertSign : X509KeyUsageFlags.DigitalSignature, true));
            return request;
        }
        var start = DateTimeOffset.UtcNow.AddDays(-1); var end = DateTimeOffset.UtcNow.AddDays(3);
        using var root = Request("Test Root", rootKey, true).CreateSelfSigned(start, end);
        using var unsignedIntermediate = Request("Test Intermediate", intermediateKey, true).Create(root, start, end.AddHours(-1), [9]);
        using var intermediate = unsignedIntermediate.CopyWithPrivateKey(intermediateKey);
        var request = Request("vpn.example.test", leafKey, false);
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("vpn.example.test"); request.CertificateExtensions.Add(san.Build());
        using var leaf = request.Create(intermediate, start, end.AddHours(-2), [10]);
        var store = NewStore();
        string chain = leaf.ExportCertificatePem() + "\n" + intermediate.ExportCertificatePem();
        store.Setup(new("接入", 443, "owner", Password(), "vpn.example.test", chain, leafKey.ExportPkcs8PrivateKeyPem()));
        var context = store.LoadServerCertificateContext();
        Assert.Equal(leaf.Thumbprint, context.TargetCertificate.Thumbprint);
        Assert.Contains(context.IntermediateCertificates, c => c.Thumbprint == intermediate.Thumbprint);
    }
}
