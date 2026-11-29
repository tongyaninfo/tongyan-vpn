using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task MapPagesReadOnlyConfirmedSessionsAndReportMembershipChanges()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        var endpoint = new IpcEndpoint(registry);
        Task<TunnelIpcResponse> Read(string? after = null) => endpoint.ExecuteAsync(new("map", "sessions.map",
            SessionId: after, PageSize: 1), default);

        var first = Assert.IsType<TunnelConnection>(registry.Start(User, "198.51.100.10", out _));
        var pending = Assert.IsType<TunnelConnection>(registry.Start(User, "198.51.100.10", out _, waitForConnect: true));
        first.ReceivedData(13);
        first.SentData(25);
        var page = Assert.IsType<TunnelMapPage>((await Read()).MapPage);
        Assert.Equal(1, page.Total);
        var item = Assert.Single(page.Items);
        Assert.Equal((first.Info.Id, "198.51.100.10", 13L, 25L),
            (item.Id, item.RemoteAddress, item.BytesReceived, item.BytesSent));

        registry.ConfirmConnected(pending);
        var next = Assert.IsType<TunnelMapPage>((await Read(item.Id)).MapPage);
        Assert.Equal(page.InstanceId, next.InstanceId);
        Assert.NotEqual(page.Generation, next.Generation);
        Assert.Equal(2, next.Total);
        Assert.Equal(pending.Info.Id, Assert.Single(next.Items).Id);

        await registry.FinishAsync(first);
        Assert.Equal("SESSION_MAP_CHANGED", (await Read(item.Id)).Code);
        Assert.Equal(1, Assert.IsType<TunnelMapPage>((await Read()).MapPage).Total);
        await registry.FinishAsync(pending);
        Assert.Empty(Assert.IsType<TunnelMapPage>((await Read()).MapPage).Items);
    }
}
