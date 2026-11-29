using System.Text.Json.Nodes;
using Tongyan.Vpn.Daemon.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class LinuxManagedNetworkTests
{
    private const string First = "192.0.2.0/24", Second = "198.51.100.0/24";
    private static ManagedNetworkPlan Plan(params string[] pools) => new(pools,
        pools.Select(p => new ManagedNatRule(p, ["0.0.0.0/0"])).ToArray());

    [Fact]
    public async Task ReusesConnectedRouteAndRecoversOnlyRecordedRoutesAfterRestart()
    {
        var host = new FakeKernel();
        host.Route(First, "vpn0");
        var net = host.Executor();
        Assert.True(await net.ApplyAsync(Plan(First, Second), default));
        Assert.False(await host.Executor().ApplyAsync(Plan(First, Second), default));
        Assert.Single(host.RouteWrites);
        Assert.Equal(1, host.TableWrites);
        host.Up = false; // 回收不依赖转发开关仍然开启。
        Assert.True(await host.Executor().ReleaseAsync(default));
        Assert.False(await net.ReleaseAsync(default));
        Assert.Contains(First, host.Routes.Keys);
        Assert.DoesNotContain(Second, host.Routes.Keys);
        Assert.Equal(2, host.TableWrites);
    }

    [Fact]
    public async Task RepairsExpressionDriftEvenIfAllCommentsStillMatch()
    {
        var host = new FakeKernel();
        var net = host.Executor();
        await net.ApplyAsync(Plan(First), default);
        var match = host.Objects.Select(o => o!["rule"]).First(r => (string?)r?["chain"] == "postrouting")!["expr"]![0]!["match"]!;
        match["right"] = "different0";
        Assert.True(await net.ApplyAsync(Plan(First), default));
        Assert.False(await net.ApplyAsync(Plan(First), default));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MissingTableAfterRestartCanRebuildOrReleaseRecordedRoutes(bool rebuild)
    {
        var host = new FakeKernel();
        host.Route(First, "vpn0", tagged: true); // 先于对账存在，相同标签也不会进入归属文件。
        await host.Executor().ApplyAsync(Plan(First, Second), default);
        Assert.Equal([Second], host.Claims);
        host.Objects.Clear();
        if (rebuild) Assert.True(await host.Executor().ApplyAsync(Plan(First, Second), default));
        Assert.True(await host.Executor().ReleaseAsync(default));
        Assert.Equal([First], host.Routes.Keys);
        Assert.Empty(host.Claims);
    }

    [Fact]
    public async Task EarlyReleaseCleansOnlyCompletedRoutesFromInterruptedIntent()
    {
        var host = new FakeKernel();
        // 模拟 SIGKILL：意图已持久化，第一条路由写入完成，后续路由和专表尚未创建。
        host.Claims.UnionWith([First, Second]);
        host.Route(First, "vpn0", tagged: true);
        host.Route(Second, "vpn0");
        Assert.True(await host.Executor().ReleaseAsync(default));
        Assert.Equal([Second], host.Routes.Keys);
        Assert.Empty(host.Claims);
    }

    [Fact]
    public async Task MismatchedTableManifestAndLedgerRefusesReclaim()
    {
        var host = new FakeKernel();
        await host.Executor().ApplyAsync(Plan(First), default);
        host.Claims.Clear();
        Assert.Equal("network-ownership-invalid", (await Assert.ThrowsAsync<ManagedNetworkException>(
            () => host.Executor().ReleaseAsync(default))).Code);
        Assert.Equal([First], host.Routes.Keys);
    }

    [Fact]
    public async Task AuditMustSucceedBeforeOwnershipOrKernelChanges()
    {
        var host = new FakeKernel();
        var network = host.Executor();
        var plan = Plan(First);
        static void FailAudit() => throw new ManagedNetworkException("audit-unavailable");
        Assert.Equal("audit-unavailable", (await Assert.ThrowsAsync<ManagedNetworkException>(
            () => network.ApplyAsync(plan, FailAudit, default))).Code);
        Assert.Empty(host.Claims);
        Assert.Empty(host.RouteWrites);
        Assert.Equal(0, host.TableWrites);
        int audits = 0;
        Assert.True(await network.ApplyAsync(plan, () => audits++, default));
        Assert.False(await network.ApplyAsync(plan, FailAudit, default));
        host.Objects.Clear();
        Assert.Equal("audit-unavailable", (await Assert.ThrowsAsync<ManagedNetworkException>(
            () => network.ApplyAsync(plan, FailAudit, default))).Code);
        Assert.Empty(host.Objects);
        Assert.True(await network.ApplyAsync(plan, () => audits++, default));
        Assert.Equal(2, audits);
    }

    [Fact]
    public async Task UnownedTableOrUnlabelledForeignRulePreventsAllChanges()
    {
        var host = new FakeKernel();
        var net = host.Executor();
        await net.ApplyAsync(Plan(First), default);
        host.Objects.Add(JsonNode.Parse("""{"rule":{"table":"tongyan_vpn","family":"ip","chain":"postrouting","expr":[{"return":null}]}}"""));
        Assert.Equal("network-table-conflict", (await Assert.ThrowsAsync<ManagedNetworkException>(() => net.ApplyAsync(Plan(Second), default))).Code);
        Assert.Equal("network-table-conflict", (await Assert.ThrowsAsync<ManagedNetworkException>(() => net.ReleaseAsync(default))).Code);
        Assert.Single(host.RouteWrites);
        Assert.Equal(1, host.TableWrites);
        host.Objects.RemoveAt(host.Objects.Count - 1);
        var ownership = host.Objects.Select(o => o!["rule"]).First(r => (string?)r?["chain"] == "ownership")!;
        ownership["comment"] = "another-owner";
        Assert.Equal("network-table-conflict", (await Assert.ThrowsAsync<ManagedNetworkException>(() => net.ReleaseAsync(default))).Code);
    }

    [Fact]
    public async Task FailedAtomicChangeRestoresAddedAndRemovedRoutes()
    {
        var host = new FakeKernel();
        var net = host.Executor();
        await net.ApplyAsync(Plan(First), default);
        host.FailTableWrite = true;
        Assert.Equal("network-command-failed", (await Assert.ThrowsAsync<ManagedNetworkException>(() => net.ApplyAsync(Plan(Second), default))).Code);
        Assert.Equal([First], host.Routes.Keys);
        Assert.False(await net.ApplyAsync(Plan(First), default));
    }

    [Fact]
    public async Task ForeignRoutesAreNeverReplacedOrClaimed()
    {
        var host = new FakeKernel();
        var net = host.Executor();
        host.Route("198.51.100.128/25", "lan0");
        Assert.Equal("network-route-conflict", (await Assert.ThrowsAsync<ManagedNetworkException>(() => net.ApplyAsync(Plan(First, Second), default))).Code);
        Assert.Empty(host.RouteWrites);
        // 即使路由的协议和 metric 相同，也必须有本项目现存归属清单才能回收。
        host.Route(First, "vpn0", tagged: true);
        await net.ApplyAsync(Plan(First), default);
        await net.ReleaseAsync(default);
        Assert.Empty(host.RouteWrites);
        Assert.Contains(First, host.Routes.Keys);
    }

    [Fact]
    public async Task RefusesDownInterfacesAndDisabledForwardingBeforeMutation()
    {
        var host = new FakeKernel { Up = false };
        Assert.Equal("network-forwarding-disabled", (await Assert.ThrowsAsync<ManagedNetworkException>(
            () => host.Executor().ApplyAsync(Plan(First), default))).Code);
        host.Up = true;
        host.TunKind = "veth";
        Assert.Equal("network-interface-invalid", (await Assert.ThrowsAsync<ManagedNetworkException>(
            () => host.Executor().ApplyAsync(Plan(First), default))).Code);
        Assert.Empty(host.RouteWrites);
        Assert.Equal(0, host.TableWrites);
    }

    [Fact]
    public async Task OldLeaseCannotFallThroughToCurrentAllDestinationsPool()
    {
        var host = new FakeKernel();
        ManagedNetworkPlan plan = new([First], [
            new("192.0.2.2/32", []), new("192.0.2.3/32", [Second]), new(First, ["0.0.0.0/0"])]);
        await host.Executor().ApplyAsync(plan, default);
        var rules = host.Objects.Select(o => o!["rule"]).Where(r => (string?)r?["chain"] == "from_tun")
            .Select(r => r!["expr"]!.AsArray()).ToArray();
        Assert.Equal("192.0.2.2", (string?)rules[0][0]!["match"]!["right"]);
        Assert.Equal("return", rules[0].Last()!.AsObject().Single().Key);
        Assert.Equal("masquerade", rules[1].Last()!.AsObject().Single().Key);
        Assert.Equal("192.0.2.3", (string?)rules[2][0]!["match"]!["right"]);
        Assert.Equal("return", rules[2].Last()!.AsObject().Single().Key);
        Assert.Equal("masquerade", rules[3].Last()!.AsObject().Single().Key);
    }

    [Theory]
    [InlineData("vpn0", "wan0", true)]
    [InlineData("vpn0", "lan1", true)]
    [InlineData("vpn0", "vpn0", false)]
    [InlineData("vpn0", "lo", false)]
    [InlineData("other-tun", "wan0", false)]
    [InlineData(null, "wan0", false)]
    public async Task OnlyForwardedTunPacketsCanReachMasquerade(string? input, string output, bool expected)
    {
        var host = new FakeKernel();
        await host.Executor().ApplyAsync(Plan(First), default);
        var hook = Assert.Single(host.Objects.Select(o => o!["rule"]), r => (string?)r?["chain"] == "postrouting")!;
        var expr = hook["expr"]!.AsArray();
        Assert.Equal("from_tun", (string?)expr.Last()!["jump"]!["target"]);
        bool dispatch = expr.SkipLast(1).All(e => {
            var match = e!["match"]!;
            string? actual = (string?)match["left"]!["meta"]!["key"] switch {
                "iifname" => input, "oifname" => output, _ => throw new InvalidOperationException() };
            return actual != null && (string?)match["op"] switch {
                "==" => actual == (string?)match["right"], "!=" => actual != (string?)match["right"],
                _ => throw new InvalidOperationException() };
        });
        Assert.Equal(expected, dispatch);
    }

    [Fact]
    public async Task UpgradesAnOwnedFixedEgressTableWithoutRecreatingItsRoutes()
    {
        var host = new FakeKernel();
        var plan = Plan(First);
        await host.Executor().ApplyAsync(plan, default);
        // 构造上一版真实表形态：源/目的匹配规则直接在 postrouting 链，前置两个接口条件。
        var entry = host.Objects.Single(o => (string?)o!["rule"]?["chain"] == "postrouting")!;
        int position = host.Objects.IndexOf(entry);
        var original = entry["rule"]!;
        var oldGuard = original.DeepClone();
        oldGuard["expr"] = JsonNode.Parse("""[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"vpn0"}},{"return":null}]""");
        original["expr"] = JsonNode.Parse("""[{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"wan0"}},{"return":null}]""");
        host.Objects.Insert(position, new JsonObject { ["rule"] = oldGuard });
        host.Objects.Remove(host.Objects.Single(o => (string?)o!["chain"]?["name"] == "from_tun"));
        foreach (var old in host.Objects.Select(o => o!["rule"]).Where(r => (string?)r?["chain"] == "from_tun"))
            old!["chain"] = "postrouting";
        var oldSnapshot = host.Objects.DeepClone();
        host.FailTableWrite = true;
        await Assert.ThrowsAsync<ManagedNetworkException>(() => host.Executor().ApplyAsync(plan, default));
        Assert.True(JsonNode.DeepEquals(oldSnapshot, host.Objects));
        Assert.True(await host.Executor().ApplyAsync(plan, default));
        Assert.False(await host.Executor().ApplyAsync(plan, default));
        Assert.Single(host.RouteWrites);
        Assert.Equal([First], host.Claims);
        Assert.DoesNotContain("wan0", host.Objects.ToJsonString());
        Assert.Contains(host.Objects, o => (string?)o!["chain"]?["name"] == "from_tun");
    }

    // 模拟来自 iproute2 与 nft 的内核快照，全套测试不启动工具、不使用真实接口或权限。
    private sealed class FakeKernel : IManagedRouteJournal
    {
        public readonly JsonArray Objects = [];
        public readonly Dictionary<string, JsonObject> Routes = [];
        public readonly List<string> RouteWrites = [];
        public int TableWrites { get; private set; }
        public bool FailTableWrite { get; set; }
        public bool Up { get; set; } = true;
        public string TunKind { get; set; } = "tun";
        public HashSet<string> Claims { get; private set; } = [];
        public HashSet<string> Load() => Claims.ToHashSet(StringComparer.Ordinal);
        public void Save(HashSet<string> routes) => Claims = routes.ToHashSet(StringComparer.Ordinal);

        public LinuxManagedNetwork Executor() => new("vpn0", (tool, args, input, _) =>
            Task.FromResult(Run(tool, args, input)), _ => Task.FromResult(Up ? "1" : "0"), this);

        public void Route(string prefix, string dev, bool tagged = false)
        {
            var route = new JsonObject { ["dst"] = prefix, ["dev"] = dev, ["scope"] = "link", ["protocol"] = tagged ? "242" : "kernel" };
            if (tagged) route["metric"] = 42752;
            Routes[prefix] = route;
        }

        private string Run(string tool, string[] args, string? input)
        {
            if (tool == "ip")
            {
                if (args.Contains("link") && args.Contains("show"))
                    return """[{"ifname":"vpn0","flags":["UP"],"operstate":"UNKNOWN","linkinfo":{"info_kind":"TUNKIND","info_data":{"type":"tun"}}}]""".Replace("TUNKIND", TunKind);
                Assert.DoesNotContain("address", args);
                if (args.Contains("show")) return new JsonArray(Routes.Values.Select(o => o.DeepClone()).ToArray()).ToJsonString();
                Assert.Equal(["-4", "route"], args[..2]);
                Assert.Equal(["dev","vpn0","table","main","scope","link","proto","242","metric","42752"], args[4..]);
                RouteWrites.Add(args[2] + " " + args[3]);
                if (args[2] == "del") Assert.True(Routes.Remove(args[3]));
                else { Assert.False(Routes.ContainsKey(args[3])); Route(args[3], "vpn0", tagged: true); }
                return "";
            }
            Assert.Equal("nft", tool);
            if (args.Contains("list"))
            {
                var items = args.Contains("tables") ? new JsonArray(Objects.Where(o => o!["table"] != null).Select(o => o!.DeepClone()).ToArray())
                    : Objects.DeepClone();
                return new JsonObject { ["nftables"] = items }.ToJsonString();
            }
            if (args.Contains("-c")) return "";
            if (FailTableWrite) { FailTableWrite = false; throw new ManagedNetworkException("network-command-failed"); }
            TableWrites++;
            var commands = JsonNode.Parse(input!)!["nftables"]!.AsArray();
            foreach (var command in commands)
            {
                var op = command!.AsObject().Single();
                if (op.Key == "delete")
                {
                    Assert.Equal(Objects[0]!["table"]!["handle"]!.ToString(), op.Value!["table"]!["handle"]!.ToString());
                    Objects.Clear();
                    continue;
                }
                var value = op.Value!.DeepClone();
                if (op.Key == "create")
                {
                    Assert.Empty(Objects);
                    value["table"]!["handle"] = 10 + TableWrites;
                }
                Objects.Add(value);
            }
            return "";
        }
    }
}
