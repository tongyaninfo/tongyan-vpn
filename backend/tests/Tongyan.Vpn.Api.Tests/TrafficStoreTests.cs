using System.Security.Cryptography;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Api.Tests;

[Collection("Management auth fixtures")]
public sealed class TrafficStoreTests
{
    private static readonly DateTimeOffset Start = DateTimeOffset.UnixEpoch.AddDays(20_000);

    private static VpnStore Open()
    {
        var store = new VpnStore(Directory.CreateTempSubdirectory("vpn-traffic-").FullName);
        store.Migrate();
        return store;
    }

    [Fact]
    public async Task ImmutableBatchesCombineAcrossRestartWithoutDoubleCountingAndRetainCoverageGaps()
    {
        var store = Open();
        var a = new TrafficBucketWrite("a", Start, 0b111, 30, 14,
            new Dictionary<string, TrafficByteCount> { ["101"] = new(10, 3), ["102"] = new(20, 11) });
        await Task.WhenAll(Task.Run(() => store.WriteTrafficBucket(a)), Task.Run(() => store.WriteTrafficBucket(a)));
        var restarted = new VpnStore(store.DataDirectory);
        restarted.WriteTrafficBucket(new("b", Start, 0b1100, 4, 7, new Dictionary<string, TrafficByteCount> { ["101"] = new(4, 7) }));
        restarted.WriteTrafficBucket(new("c", Start.AddSeconds(10), 1023, 0, 0, new Dictionary<string, TrafficByteCount>()));

        var server = store.QueryTraffic(Start, Start.AddSeconds(30), null);
        Assert.Equal(34, server.RxBytes);
        Assert.Equal(21, server.TxBytes);
        Assert.Equal(10, server.StepSeconds);
        Assert.Equal([4, 10, 0], server.Points.Select(p => p.CoveredSeconds));
        var user = store.QueryTraffic(Start.ToOffset(TimeSpan.FromHours(8)), Start.AddSeconds(30), "101");
        Assert.Equal(TimeSpan.Zero, user.From.Offset);
        Assert.Equal(14, user.RxBytes);
        Assert.Equal(10, user.TxBytes);
        Assert.Equal(server.Points.Select(p => p.CoveredSeconds), user.Points.Select(p => p.CoveredSeconds));
        Assert.Equal(0, store.QueryTraffic(Start, Start.AddSeconds(30), "103").RxBytes);

        // 任一数据行不合法时整批回滚，前一批次不受影响。
        Assert.Throws<ArgumentException>(() => store.WriteTrafficBucket(a with { BatchId = "invalid", RxBytes = 31 }));
        Assert.Equal(34, store.QueryTraffic(Start, Start.AddSeconds(10), null).RxBytes);
        var longRange = store.QueryTraffic(Start, Start.AddDays(90), null);
        Assert.InRange(longRange.Points.Length, 1, 600);
        Assert.Equal(server.RxBytes, longRange.RxBytes);
        Assert.Equal(14, longRange.Points[0].CoveredSeconds);
        Assert.Throws<StoreFault>(() => store.QueryTraffic(Start.AddSeconds(1), Start.AddSeconds(20), null));
        Assert.Throws<StoreFault>(() => store.QueryTraffic(Start, Start.AddDays(90).AddSeconds(10), null));
        Assert.Throws<StoreFault>(() => store.QueryTraffic(Start, Start.AddSeconds(10), "0"));
        Assert.Throws<StoreFault>(() => store.QueryTraffic(Start, Start, null));
        var pruned = store.PruneExpiredWithCounts(Start.AddDays(90).AddSeconds(10), 90, 180);
        Assert.Equal(5, pruned.Traffic);
        Assert.Equal([0, 10, 0], store.QueryTraffic(Start, Start.AddSeconds(30), null).Points.Select(p => p.CoveredSeconds));
    }

    [Fact]
    public void LastVpnLoginTracksOnlyAcceptedVpnAuthenticationWithoutUpdatingAuthorizationRevision()
    {
        var store = Open();
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        store.Setup(new("Traffic QA", 443, "operator", password));
        var group = store.SaveGroup(null, new("grp", "192.0.2.0/28", [], [], ["198.51.100.0/24"],
            60, false, 1400, true), "operator");
        var user = store.SaveUser(null, new("member", "Admin", true, [group.Id], password), "operator");
        UserInfo Read() => store.ListUsers().Items.Single(item => item.Id == user.Id);
        Assert.Null(user.LastVpnLoginIp);
        Assert.Null(user.LastVpnLoginUtc);
        Assert.NotNull(store.LoginAdmin("member", password, "192.0.2.4"));
        Assert.Null(Read().LastVpnLoginUtc);
        Assert.Null(store.AuthenticateVpn("member", password, "absent", "192.0.2.5"));
        Assert.NotNull(store.AuthenticateVpn("member", password, "grp", "192.0.2.6"));
        var first = Read();
        Assert.Equal("192.0.2.6", first.LastVpnLoginIp);
        Assert.Equal(TimeSpan.Zero, first.LastVpnLoginUtc!.Value.Offset);
        Assert.Null(store.AuthenticateVpn("member", password + "_", "grp", "192.0.2.9"));
        Assert.NotNull(store.LoginAdmin("member", password, "192.0.2.8"));
        Assert.Equal(first.LastVpnLoginUtc, Read().LastVpnLoginUtc);
        Assert.Equal(first.LastVpnLoginIp, Read().LastVpnLoginIp);
        Assert.NotNull(store.AuthenticateVpn("member", password, "grp", "192.0.2.7"));
        var latest = Read();
        Assert.Equal("192.0.2.7", latest.LastVpnLoginIp);
        Assert.True(latest.LastVpnLoginUtc >= first.LastVpnLoginUtc);
        Assert.Equal(user.Revision, latest.Revision);
    }
}
