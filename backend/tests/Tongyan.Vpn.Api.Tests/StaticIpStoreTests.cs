using System.Security.Cryptography;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class StaticIpStoreTests
{
    private const string Actor = "operator";
    private readonly VpnStore store = new(Directory.CreateTempSubdirectory("vpn-static-ips-").FullName);
    private readonly string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
    private readonly GroupInfo group;
    private readonly UserInfo first;
    private readonly UserInfo second;
    private readonly string cookie;

    public StaticIpStoreTests()
    {
        store.Migrate();
        store.Setup(new("静态地址", 443, Actor, password));
        cookie = store.LoginAdmin(Actor, password, "local")!.Cookie;
        group = store.SaveGroup(null, Group("Operators", "192.168.98.0/23"), Actor, cookie);
        first = store.SaveUser(null, new("member1", "User", true, [group.Id], password), Actor, cookie);
        second = store.SaveUser(null, new("member2", "User", true, [group.Id], password), Actor, cookie);
    }

    private static GroupRequest Group(string name, string pool, int revision = 0) =>
        new(name, pool, [], [], ["198.51.100.0/24"], 60, false, 1400, true, revision);

    [Fact]
    public void MembershipChangesPreserveRetainedBindingsAndRebaseUsesWholeCidr()
    {
        var original = store.SaveStaticIp(new(first.Id, group.Id, "192.168.99.0"), Actor, cookie);
        var other = store.SaveGroup(null, Group("Other", "10.24.0.0/24"), Actor, cookie);
        var user = store.SaveUser(first.Id, new(first.Username, "User", true, [group.Id, other.Id], Revision: first.Revision), Actor, cookie);
        Assert.Equal(original, Assert.Single(store.ListStaticIps(null, "MEMBER1", 1, 10).Items));
        Assert.Empty(store.ListStaticIpUsers(other.Id, second.Username, 1, 10).Items);
        Assert.Equal(other.Id, Assert.Single(store.ListStaticIpGroups(first.Id, "oth", 1, 10).Items).Id);

        var moved = store.SaveGroup(group.Id, Group(group.Name, "192.168.16.0/23", group.Revision), Actor, cookie);
        Assert.Empty(store.ListStaticIps(null, "192.168.99.", 1, 10).Items);
        var rebound = Assert.Single(store.ExportStaticIps(group.Id, "192.168.17.", Actor, cookie));
        Assert.Equal("192.168.17.0", rebound.Address);
        Assert.True(rebound.Revision > original.Revision);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.DeleteStaticIp(first.Id, group.Id, original.Revision, Actor, cookie)).Status);
        var fault = Assert.Throws<StoreFault>(() => store.SaveGroup(group.Id, Group(group.Name, "192.168.16.0/24", moved.Revision), Actor, cookie));
        Assert.Equal(409, fault.Status);
        Assert.Contains(first.Username, fault.Message);
        Assert.Equal(rebound, Assert.Single(store.ListStaticIps(null, null, 1, 10).Items));
        store.SaveUser(first.Id, new(first.Username, "User", true, [other.Id], Revision: user.Revision), Actor, cookie);
        Assert.Empty(store.ListStaticIps(null, null, 1, 10).Items);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveStaticIp(new(first.Id, group.Id, "192.168.16.9"), Actor, cookie)).Status);
    }

    [Fact]
    public void ValidationAndImportAreAtomicAndTwoMembersCanExchangeUnusedAddresses()
    {
        foreach (var address in new[] { "192.168.98.", "192.168.98.01", "192.168.98.0", "192.168.98.1", "192.168.99.255", "192.168.100.4", "::1" })
            Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveStaticIp(new(first.Id, group.Id, address), Actor, cookie)).Status);
        var a = store.SaveStaticIp(new(first.Id, group.Id, "192.168.98.12"), Actor, cookie);
        var b = store.SaveStaticIp(new(second.Id, group.Id, "192.168.98.13"), Actor, cookie);
        StaticIpImportRow Row(int line, UserInfo member, string address) => new(line, member.Username, group.Name, address);
        var fault = Assert.Throws<StoreFault>(() => store.ImportStaticIps([Row(2, first, b.Address), Row(3, second, "192.168.99.255")], Actor, cookie));
        Assert.Contains("第 3 行", fault.Message);
        Assert.Equal(a, Assert.Single(store.ListStaticIps(null, a.Username, 1, 10).Items));
        Assert.Equal(2, store.ImportStaticIps([Row(2, first, b.Address), Row(3, second, a.Address)], Actor, cookie));
        Assert.Equal(a.Username, Assert.Single(store.ListStaticIps(null, b.Address, 1, 10).Items).Username);
        Assert.Equal(b.Username, Assert.Single(store.ListStaticIps(null, a.Address, 1, 10).Items).Username);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.ImportStaticIps([Row(2, second, b.Address)], Actor, cookie)).Status);
        Assert.Equal(b.Username, Assert.Single(store.ListStaticIps(null, a.Address, 1, 10).Items).Username);
    }

    [Fact]
    public void RemovingAndReaddingMembershipCannotReuseAnOldStaticRevision()
    {
        var stale = store.SaveStaticIp(new(first.Id, group.Id, "192.168.98.20"), Actor, cookie);
        for (int i = 0; i < 8; i++)
            stale = store.SaveStaticIp(new(first.Id, group.Id, stale.Address, stale.Revision), Actor, cookie);
        var removed = store.SaveUser(first.Id, new(first.Username, "User", true, [], Revision: first.Revision), Actor, cookie);
        store.SaveUser(first.Id, new(first.Username, "User", true, [group.Id], Revision: removed.Revision), Actor, cookie);
        var current = store.SaveStaticIp(new(first.Id, group.Id, "192.168.98.21"), Actor, cookie);
        Assert.True(current.Revision > stale.Revision);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SaveStaticIp(new(first.Id, group.Id, stale.Address, stale.Revision), Actor, cookie)).Status);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.DeleteStaticIp(first.Id, group.Id, stale.Revision, Actor, cookie)).Status);
        Assert.Equal(current, Assert.Single(store.ListStaticIps(group.Id, null, 1, 10).Items));
    }

    [Fact]
    public void BareNetworkAddressIsNormalizedTo24AndOtherBareAddressesAreRejected()
    {
        var a = store.SaveStaticIp(new(first.Id, group.Id, "192.168.98.42"), Actor, cookie);
        var moved = store.SaveGroup(group.Id, Group(group.Name, "192.168.16.0", group.Revision), Actor, cookie);
        Assert.Equal("192.168.16.0/24", moved.AddressPool);
        Assert.Equal("192.168.16.42", Assert.Single(store.ListStaticIps(a.GroupId, null, 1, 10).Items).Address);
        Assert.Equal(400, Assert.Throws<StoreFault>(() => store.SaveGroup(group.Id, Group(group.Name, "192.168.32.9", moved.Revision), Actor, cookie)).Status);
    }

    [Fact]
    public void ActiveLeaseCannotBeReassignedEvenAfterItsGroupMovedAway()
    {
        var other = store.SaveGroup(null, Group("Other", "192.168.16.0/23"), Actor, cookie);
        var userInBoth = store.SaveUser(second.Id, new(second.Username, "User", true, [other.Id, group.Id], Revision: second.Revision), Actor, cookie);
        var session = new TunnelSessionInfo("501", userInBoth.Id, userInBoth.Username, other.Name, "192.168.16.42", "192.0.2.14",
            DateTimeOffset.UtcNow, 0, 0)
        { GroupId = other.Id };
        store.StartTunnel(session);
        store.SaveStaticIp(new(second.Id, other.Id, session.Address), Actor, cookie);
        store.SaveStaticIp(new(second.Id, group.Id, "192.168.98.42"), Actor, cookie);
        store.SaveGroup(other.Id, Group(other.Name, "192.168.32.0/23", other.Revision), Actor, cookie);
        var move = Group(group.Name, "192.168.16.0/23", group.Revision);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.SaveGroup(group.Id, move, Actor, cookie)).Status);
        store.EndTunnel(session, "client-disconnected");
        store.SaveGroup(group.Id, move, Actor, cookie);
        Assert.Equal(session.Address, Assert.Single(store.ListStaticIps(group.Id, null, 1, 10).Items).Address);
        Assert.Equal(session.Address, Assert.Single(store.ListHistory().Items).Address);
    }

    [Fact]
    public void PreviewDetectsStaticChangesAndOlderBackupsWithoutBindingsRestoreDynamicAllocation()
    {
        var old = store.ExportSettingsBackup(Actor, cookie, "json");
        var preview = store.PreviewSettingsBackup(old, Actor, cookie);
        store.SaveStaticIp(new(first.Id, group.Id, "192.168.98.42"), Actor, cookie);
        Assert.Equal(409, Assert.Throws<StoreFault>(() => store.ImportSettingsBackup(old, Actor, cookie, preview.State, "json", Guid.NewGuid().ToString())).Status);
        var current = store.PreviewSettingsBackup(old, Actor, cookie);
        store.ImportSettingsBackup(old, Actor, cookie, current.State, "json", Guid.NewGuid().ToString());
        Assert.Empty(store.ListStaticIps(null, null, 1, 10).Items);
    }
}
