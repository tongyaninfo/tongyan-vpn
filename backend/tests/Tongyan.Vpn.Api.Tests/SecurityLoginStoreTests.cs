using System.Security.Cryptography;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class SecurityLoginStoreTests
{
    [Fact]
    public void ThresholdUpdatesApplyOnFailureAndKeepExistingLocks()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-security-login-test-").FullName);
        store.Migrate();
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        store.Setup(new("Test", 443, "operator", password));
        var admin = store.LoginAdmin("operator", password, "192.0.2.100")!;
        const string invalid = "synthetic-invalid";
        const string sourceA = "192.0.2.1";
        const string sourceB = "192.0.2.2";
        const string sourceC = "192.0.2.3";

        Assert.Null(store.LoginAdmin(" member ", invalid, sourceA));
        Assert.Null(store.LoginAdmin("MEMBER", invalid, sourceB));
        var first = Assert.Single(store.ListSecurityLoginFailures("member", sourceA, null, null, null, 1, 10).Items);
        Assert.Equal(" member ", first.Username);
        Assert.Null(first.AccountLockedUntil);
        var rule = store.SaveSecurityLoginRule(new SecurityLoginRule(1, 2, 1), "operator", admin.Cookie);

        // 现有账号计数仍在窗口内，但只有下一次实际失败才触发调低后的阈值。
        Assert.DoesNotContain(store.ListAudit().Items, row => row.Action == "auth.lock");
        Assert.Null(store.AuthenticateVpn("member", invalid, null, sourceB));
        var triggered = Assert.Single(store.ListSecurityLoginFailures("member", null, "vpn", null, null, 1, 10).Items);
        Assert.InRange(triggered.AccountLockedUntil!.Value, first.OccurredAt.AddMinutes(15).AddSeconds(-5),
            first.OccurredAt.AddMinutes(15));
        Assert.NotNull(triggered.SourceLockedUntil);

        store.SaveSecurityLoginRule(rule with { AccountThreshold = 1000, SourceThreshold = 1000 }, "operator", admin.Cookie);
        var reopened = new VpnStore(store.DataDirectory);
        Assert.Equal(429, Assert.Throws<StoreFault>(() => reopened.LoginAdmin("member", invalid, sourceC)).Status);
        Assert.Equal(429, Assert.Throws<StoreFault>(() => reopened.LoginAdmin("operator", password, "::ffff:" + sourceB)).Status);
        Assert.Equal(3, reopened.ListSecurityLoginFailures(null, null, null, null, null, 1, 10).Total);

        reopened.PruneExpired(DateTimeOffset.UtcNow.AddMinutes(16), 90, 180);
        Assert.Equal(2, reopened.ListAudit().Items.Count(row => row.Action == "auth.unlock.expired"));
        Assert.NotNull(reopened.LoginAdmin("operator", password, sourceB));
        reopened.PruneExpired(DateTimeOffset.UtcNow.AddDays(181), 90, 180);
        Assert.Empty(reopened.ListSecurityLoginFailures(null, null, null, null, null, 1, 10).Items);

        Assert.Null(reopened.LoginAdmin("name\u001B\u202E\U000E0001", invalid, sourceC));
        var sanitized = Assert.Single(reopened.ListSecurityLoginFailures("name", null, null, null, null, 1, 10).Items);
        Assert.Equal("name\uFFFD\uFFFD\uFFFD", sanitized.Username);
    }
}
