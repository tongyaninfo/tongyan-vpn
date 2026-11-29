using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class TunNameTests
{
    [Fact]
    public async Task ChangeRequiresTheObservedInterfaceAndRevision()
    {
        string actual = "tongyanvpn0";
        int changes = 0;
        var control = new TunNameCoordinator(12, () => actual, _ => true,
            name => name == "occupied" ? 13u : 0u, (_, name, _) =>
            {
                changes++;
                actual = name;
                return Task.FromResult("OK");
            });
        var initial = control.ReadStatus()!;
        var request = new TunNameRequest("office-vpn", initial.InterfaceIndex, initial.Name, true, initial.Revision);

        Assert.Equal("INVALID_REQUEST", (await control.ApplyAsync(request with { Name = "vpn0" }, default)).Code);
        Assert.Equal("TUN_STATE_CONFLICT", (await control.ApplyAsync(request with { InterfaceIndex = 99 }, default)).Code);
        Assert.Equal("TUN_NAME_IN_USE", (await control.ApplyAsync(request with { Name = "occupied" }, default)).Code);
        Assert.Equal(0, changes);

        var applied = await control.ApplyAsync(request, default);
        Assert.Equal("OK", applied.Code);
        Assert.Equal("office-vpn", applied.Status?.Name);
        Assert.Equal(12u, applied.Status?.InterfaceIndex);
        Assert.NotEqual(initial.Revision, applied.Status?.Revision);
        var stale = request with { Name = "another-vpn", ExpectedName = "office-vpn" };
        Assert.Equal("TUN_STATE_CONFLICT", (await control.ApplyAsync(stale, default)).Code);
        Assert.Equal(1, changes);
    }

    [Fact]
    public async Task ConcurrentChangeIsRejectedAndStatusStaysReadOnlyUntilApplied()
    {
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string actual = "tongyanvpn0";
        var control = new TunNameCoordinator(12, () => actual, _ => true, _ => 0, async (_, to, _) =>
        {
            await finish.Task;
            actual = to;
            return "OK";
        });
        var snapshot = control.ReadStatus()!;
        var request = new TunNameRequest("new-tun", 12, snapshot.Name, true, snapshot.Revision);
        var first = control.ApplyAsync(request, default);
        Assert.False(control.ReadStatus()!.Editable);
        Assert.Equal("TUN_BUSY", (await control.ApplyAsync(request, default)).Code);
        finish.SetResult();
        Assert.Equal("OK", (await first).Code);
        Assert.True(control.ReadStatus()!.Editable);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ManagedChangeUsesTheNewNameOrRestoresTheOldPolicy(bool rejectNewPolicy)
    {
        const string before = "tongyanvpn0", after = "office-vpn";
        string actual = before, executor = before;
        List<string> operations = [];
        var network = new ManagedNetworkController("managed", before, () => new([], []),
            (_, _, _) =>
            {
                operations.Add("apply " + executor);
                if (rejectNewPolicy && executor == after) throw new ManagedNetworkException("network-route-conflict");
                return Task.FromResult(true);
            }, _ =>
            {
                operations.Add("release " + executor);
                return Task.FromResult(true);
            }, (_, _) => { });
        await network.ReconcileAsync(default);

        string result = await network.RenameTunAsync(before, after, () => actual, (from, to, _) =>
        {
            Assert.Equal(actual, from);
            operations.Add("rename " + to);
            actual = to;
            return Task.FromResult("OK");
        }, name => executor = name, default);

        string[] expected = rejectNewPolicy
            ? ["apply " + before, "release " + before, "rename " + after, "apply " + after,
                "release " + after, "rename " + before, "apply " + before]
            : ["apply " + before, "release " + before, "rename " + after, "apply " + after];
        Assert.Equal(expected, operations);
        Assert.Equal(rejectNewPolicy ? "TUN_RENAME_FAILED" : "OK", result);
        Assert.Equal(rejectNewPolicy ? before : after, network.Status().Tun);
        Assert.Equal("applied", network.Status().State);
    }
}
