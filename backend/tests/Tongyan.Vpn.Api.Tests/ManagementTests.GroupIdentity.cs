using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

public sealed partial class ManagementTests
{
    [Fact]
    public void TunnelCommitRequiresTheSameGroupIdAfterAGroupNameIsReused()
    {
        var directory = TemporaryDirectory();
        var store = new VpnStore(directory);
        store.Migrate();
        store.Setup(Setup(Password()));

        var firstRequest = Group();
        var secondRequest = Group() with { Name = "second", AddressPool = "10.34.0.0/24" };
        var first = store.SaveGroup(null, firstRequest, "operator");
        var second = store.SaveGroup(null, secondRequest, "operator");
        var member = store.SaveUser(null, new("member", "User", true, [first.Id, second.Id], Password()), "operator");
        first = store.SaveGroup(first.Id, firstRequest with { Revision = first.Revision, SessionTimeoutMinutes = 120 }, "operator");
        var selected = store.ValidateVpnAccess(member.Id, first.Name)!;
        var session = new TunnelSessionInfo("401", member.Id, member.Username, first.Name, "10.33.0.2",
            "203.0.113.9", DateTimeOffset.UtcNow, 0, 0) { GroupId = selected.Group.Id };

        // 准入复核后发生重命名。两个组独立递增修订号，接手旧名称的组可恰好匹配旧修订。
        store.SaveGroup(first.Id, firstRequest with { Name = "first-renamed", Revision = first.Revision }, "operator");
        second = store.SaveGroup(second.Id, secondRequest with { Name = first.Name, Revision = second.Revision }, "operator");
        Assert.Equal(selected.Group.Revision, second.Revision);
        Assert.NotEqual(selected.Group.Id, second.Id);

        var fault = Assert.Throws<StoreFault>(() => store.StartTunnel(session, selected.Group.Revision, selected.UserRevision));
        Assert.Equal(409, fault.Status);
        Assert.Empty(store.ListHistory().Items);
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = Path.Combine(directory, "vpn.sqlite3"), Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        using var leases = db.CreateCommand();
        leases.CommandText = "SELECT count(*) FROM leases";
        Assert.Equal(0L, leases.ExecuteScalar());

        var current = store.ValidateVpnAccess(member.Id, second.Name)!;
        var admitted = session with { Id = "402", GroupId = current.Group.Id, Address = "10.34.0.2" };
        store.StartTunnel(admitted, current.Group.Revision, current.UserRevision);
        var history = Assert.Single(store.QuerySessionAudits(new(), 1, 10).Items);
        Assert.Equal(admitted.Id, history.Id);
        Assert.Equal(second.Id, history.GroupId);
        Assert.Equal(1L, leases.ExecuteScalar());
    }
}
