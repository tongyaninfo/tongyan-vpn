using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    [Fact]
    public async Task ManagedNetworkKeepsPendingAndOldLeasesUntilDisconnect()
    {
        long id = 0;
        var registry = new TunnelRegistry(() => ++id, (_, _, _) => { }, (_, _) => { }, () => { });
        var old = Assert.IsType<TunnelConnection>(registry.Start(User, "source", out _, waitForConnect: true));
        var current = Group with { FullTunnel = true, AllowedNetworks = ["0.0.0.0/0"] };
        var plans = new List<ManagedNetworkPlan>();
        var controller = new ManagedNetworkController("managed", "tun0",
            () => ManagedNetworkPlan.Create([current], registry.ManagedNetworkOverrides),
            (plan, beforeChange, _) => { beforeChange(); plans.Add(plan); return Task.FromResult(true); },
            _ => Task.FromResult(true), (_, _) => { });

        // 同一修订号的恢复也要保留旧租约的拆分策略，精确源排在新的 /0 出站策略之前。
        Assert.True(await controller.PrepareConnectionAsync(old, default));
        Assert.Equal([old.Info.Address + "/32", Group.AddressPool], plans.Single().NatRules.Select(rule => rule.Source));
        Assert.Equal(Group.AllowedNetworks, plans[0].NatRules[0].Destinations);
        Assert.Equal([Group.AddressPool], plans[0].Pools);
        registry.ConfirmConnected(old);
        current = current with { AddressPool = "10.60.0.0/24" };
        await controller.ReconcileAsync(default);
        Assert.Equal([old.Info.Address + "/32", current.AddressPool], plans[^1].Pools);
        Assert.True(await controller.PrepareConnectionAsync(old, default));
        await registry.FinishAsync(old);
        await controller.ReconcileAsync(default);
        Assert.Equal([current.AddressPool], plans[^1].Pools);
        Assert.Equal(["0.0.0.0/0"], Assert.Single(plans[^1].NatRules).Destinations);
        var ipc = new IpcEndpoint(registry, networkStatus: controller.Status);
        var result = await ipc.ExecuteAsync(new("probe", "network.status"), default);
        Assert.True(result.Success);
        Assert.Equal("applied", result.ManagedNetwork!.State);
        Assert.Null(result.ManagedNetwork.Egress);
        Assert.Equal(1, result.ManagedNetwork.NatRules);
    }

    [Fact]
    public async Task IpcReadsPendingImmediatelyAfterGroupSaveWithoutHostCallsOrAudit()
    {
        var (store, _, _) = CreateMultiLoginAccount();
        var registry = new TunnelRegistry(() => 1, (_, _, _) => { }, (_, _) => { }, () => { });
        bool storageAvailable = true;
        int hostCalls = 0, events = 0;
        var controller = new ManagedNetworkController("managed", "tun0",
            () => storageAvailable ? ManagedNetworkPlan.Create(store.ReadManagedNetworkGroups(), registry.ManagedNetworkOverrides)
                : throw new IOException(),
            (_, beforeChange, _) => { beforeChange(); hostCalls++; return Task.FromResult(true); },
            _ => Task.FromResult(false), (_, _) => events++);
        var ipc = new IpcEndpoint(registry, networkStatus: controller.ReadStatus);
        var query = new TunnelIpcRequest("read", "network.status");
        await controller.ReconcileAsync(default);
        var first = (await ipc.ExecuteAsync(query, default)).ManagedNetwork!;
        Assert.Equal("applied", first.State);
        var group = store.ReadManagedNetworkGroups().Single(g => g.Name == "office");
        store.SaveGroup(group.Id, new(group.Name, group.AddressPool, group.Dns, group.ExcludedRoutes,
            ["192.0.2.0/24"], group.SessionTimeoutMinutes, false, group.Mtu, true, group.Revision), "operator");
        var pending = (await ipc.ExecuteAsync(query, default)).ManagedNetwork!;
        Assert.Equal(first with { State = "pending" }, pending);
        storageAvailable = false;
        var failed = (await ipc.ExecuteAsync(query, default)).ManagedNetwork!;
        Assert.Equal(first with { State = "failed", Reason = "policy-read-failed" }, failed);
        Assert.Equal(1, hostCalls);
        Assert.Equal(2, events);
        storageAvailable = true;
        await controller.ReconcileAsync(default);
        Assert.Equal("applied", (await ipc.ExecuteAsync(query, default)).ManagedNetwork!.State);
    }

    [Fact]
    public void HostPlanAcceptsMaximumCurrentGroupsAndRejectsExcessiveOldRuleExpansion()
    {
        var networks = Enumerable.Range(1, 128).Select(i => $"192.0.2.{i}/32").ToArray();
        var groups = Enumerable.Range(0, 256).Select(i =>
            Group with { Id = i.ToString(), AddressPool = $"10.{i}.0.0/24", AllowedNetworks = networks }).ToArray();
        Assert.Equal(256, ManagedNetworkPlan.Create(groups, _ => []).NatRules.Length);
        var overrides = Enumerable.Range(0, 600).Select(i => ($"10.0.{i / 250}.{i % 250 + 2}", groups[0])).ToArray();
        var error = Assert.Throws<ManagedNetworkException>(() => ManagedNetworkPlan.Create(groups, _ => overrides));
        Assert.Equal("plan-limit", error.Code);
    }

    [Fact]
    public async Task ConnectingLeaseWaitsForEarlierApplyThenUsesSavedGroup()
    {
        var registry = new TunnelRegistry(() => 123, (_, _, _) => { }, (_, _) => { }, () => { });
        var current = Group;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var unblock = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        List<ManagedNetworkPlan> plans = [];
        var controller = new ManagedNetworkController("managed", "tun0",
            () => ManagedNetworkPlan.Create([current], registry.ManagedNetworkOverrides),
            async (plan, beforeChange, token) =>
            {
                plans.Add(plan);
                entered.TrySetResult();
                await unblock.Task.WaitAsync(token);
                beforeChange();
                return true;
            }, _ => Task.FromResult(false), (_, _) => { });
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var oldApply = controller.ReconcileAsync(deadline.Token);
        await entered.Task.WaitAsync(deadline.Token);
        current = Group with { AllowedNetworks = ["0.0.0.0/0"], FullTunnel = true };
        var connection = Assert.IsType<TunnelConnection>(registry.Start(User with { Group = current },
            "source", out _, waitForConnect: true));
        try
        {
            var ready = controller.PrepareConnectionAsync(connection, deadline.Token);
            Assert.False(ready.IsCompleted);
            unblock.SetResult();
            await oldApply;
            Assert.True(await ready);
            Assert.Equal(2, plans.Count);
            Assert.Equal(["0.0.0.0/0"], Assert.Single(plans[1].NatRules).Destinations);
        }
        finally
        {
            unblock.TrySetResult();
            await registry.FinishAsync(connection);
        }
    }

    [Fact]
    public async Task ManagedNetworkRechecksDriftAndRetriesWithoutPublishingFalseSuccess()
    {
        var clock = new NetworkClock();
        int attempts = 0;
        bool broken = true;
        List<NetworkAuditEvent> audit = [];
        var controller = new ManagedNetworkController("managed", "tun0",
            () => new([Group.AddressPool], [new(Group.AddressPool, Group.AllowedNetworks)]),
            (_, beforeChange, _) =>
            {
                attempts++;
                if (broken) throw new ManagedNetworkException("network-route-conflict");
                beforeChange();
                return Task.FromResult(true);
            }, _ => Task.FromResult(true), (code, _) => audit.Add(code), clock);
        await controller.ReconcileAsync(default);
        await controller.ReconcileAsync(default);
        Assert.Equal("failed", controller.Status().State);
        Assert.Equal("network-route-conflict", controller.Status().Reason);
        Assert.Null(controller.Status().LastAppliedAt);
        Assert.Equal([NetworkAuditEvent.ApplyRequested, NetworkAuditEvent.ApplyFailed], audit);
        broken = false;
        await controller.ReconcileAsync(default);
        Assert.Equal("applied", controller.Status().State);
        await controller.ReconcileAsync(default);
        Assert.Equal(3, attempts);
        clock.Seconds += 31;
        await controller.ReconcileAsync(default);
        Assert.Equal(4, attempts);
        Assert.Equal(2, audit.Count(code => code == NetworkAuditEvent.Applied));
        await controller.ReleaseAsync(default);
        Assert.Equal(NetworkAuditEvent.Released, audit[^1]);
    }

    [Theory]
    [InlineData(null, "tun0", "manual", null)]
    [InlineData("manual", "tun0", "manual", null)]
    [InlineData("managed", "", "failed", "invalid-interface")]
    [InlineData("managed", "-bad", "failed", "invalid-interface")]
    [InlineData("managed", "tun0 bad", "failed", "invalid-interface")]
    [InlineData("unrecognized", "tun0", "failed", "invalid-mode")]
    public async Task ManualAndInvalidModesNeverInvokeHost(string? mode, string tun, string state, string? reason)
    {
        int calls = 0;
        var controller = new ManagedNetworkController(mode, tun,
            () => { calls++; return new([], []); }, (_, _, _) => { calls++; return Task.FromResult(false); },
            _ => { calls++; return Task.FromResult(false); }, (_, _) => { });
        await controller.ReconcileAsync(default);
        Assert.Equal(state, controller.ReadStatus().State);
        await controller.ReleaseAsync(default);
        Assert.Equal(0, calls);
        Assert.Equal(state, controller.Status().State);
        Assert.Equal(reason, controller.Status().Reason);
        Assert.Null(controller.Status().Egress);
    }

    [Fact]
    public async Task DriftRepairRequiresFreshAuditAndNoOpPreservesLastApplicationTime()
    {
        var clock = new NetworkClock();
        bool drift = true, auditWritable = true;
        int writes = 0, requests = 0;
        var controller = new ManagedNetworkController("managed", "tun0",
            () => new([Group.AddressPool], [new(Group.AddressPool, Group.AllowedNetworks)]),
            (_, beforeChange, _) =>
            {
                if (!drift) return Task.FromResult(false);
                beforeChange();
                writes++;
                drift = false;
                return Task.FromResult(true);
            }, _ => Task.FromResult(false), (code, _) =>
            {
                if (code != NetworkAuditEvent.ApplyRequested) return;
                if (!auditWritable) throw new IOException();
                requests++;
            }, clock);
        await controller.ReconcileAsync(default);
        var first = controller.Status().LastAppliedAt;
        Assert.NotNull(first);
        Assert.Equal(1, requests);
        clock.Seconds += 31;
        await controller.ReconcileAsync(default);
        Assert.Equal(first, controller.Status().LastAppliedAt);
        Assert.Equal(1, requests);

        drift = true;
        auditWritable = false;
        clock.Seconds += 31;
        await controller.ReconcileAsync(default);
        Assert.Equal(1, writes);
        Assert.Equal("audit-unavailable", controller.Status().Reason);
        Assert.Equal(first, controller.Status().LastAppliedAt);
        auditWritable = true;
        await controller.ReconcileAsync(default);
        Assert.Equal(2, writes);
        Assert.Equal(2, requests);
        Assert.Equal(clock.GetUtcNow(), controller.Status().LastAppliedAt);
    }

    [Fact]
    public async Task FailedNetworkAuditPreventsHostChangeOrSuccessClaim()
    {
        int executions = 0;
        NetworkAuditEvent? failAudit = NetworkAuditEvent.ApplyRequested;
        var controller = new ManagedNetworkController("managed", "tun0", () => new([], []),
            (_, beforeChange, _) => { beforeChange(); executions++; return Task.FromResult(true); }, _ => Task.FromResult(false),
            (code, _) => { if (code == failAudit) throw new IOException(); });
        await controller.ReconcileAsync(default);
        Assert.Equal(0, executions);
        Assert.Equal("audit-unavailable", controller.Status().Reason);
        failAudit = NetworkAuditEvent.Applied;
        await controller.ReconcileAsync(default);
        Assert.Equal(1, executions);
        Assert.Equal("audit-unavailable", controller.Status().Reason);
        Assert.Null(controller.Status().LastAppliedAt);
        failAudit = null;
        await controller.ReconcileAsync(default);
        Assert.Equal("applied", controller.Status().State);
    }

    private sealed class NetworkClock : TimeProvider
    {
        internal long Seconds;
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => Seconds;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddSeconds(Seconds);
    }
}
