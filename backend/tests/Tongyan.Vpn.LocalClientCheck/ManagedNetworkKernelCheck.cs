using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;

// 仅由 check-managed-network.sh 调用。在双出口私有命名空间注入合成报文，
// 对端不知道测试租约的回程，因此收到匹配回复同时证明源转换和 TUN 回程都生效。
internal static class ManagedNetworkKernelCheck
{
    internal static async Task<int> RunAsync()
    {
        if (!OperatingSystem.IsLinux() ||
            new FileInfo("/proc/self/ns/net").LinkTarget == new FileInfo("/proc/1/ns/net").LinkTarget ||
            !NetworkInterface.GetAllNetworkInterfaces().Select(n => n.Name).ToHashSet()
                .SetEquals(["lo", "tvcheck0", "tvout0", "tvout1"]))
            throw new InvalidOperationException("Run check-managed-network.sh in an approved isolated Linux environment.");

        const string fullPool = "192.0.2.0/28", splitPool = "198.51.100.0/28";
        const string allowed = "203.0.113.10", other = "203.0.113.20";
        using var tun = LinuxTunDevice.Open("tvcheck0");
        const string stateDirectory = "/run/tvcheck-state";
        var gateway = new LinuxManagedNetwork("tvcheck0", stateDirectory);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var plan = new ManagedNetworkPlan([fullPool, splitPool],
            [new(fullPool, ["0.0.0.0/0"]), new(splitPool, [allowed + "/32"])]);
        try
        {
            if (!await gateway.ApplyAsync(plan, deadline.Token))
                throw new IOException("First apply did not create the expected kernel state.");
            // 新实例模拟进程重启后重新读取内核状态。
            if (await new LinuxManagedNetwork("tvcheck0", stateDirectory).ApplyAsync(plan, deadline.Token))
                throw new IOException("A second apply changed the same kernel state.");
            CheckEcho(tun, "192.0.2.2", allowed, 9, true);
            CheckEcho(tun, "192.0.2.2", other, 1, true);
            CheckEcho(tun, "192.0.2.3", other, 2, true);
            CheckEcho(tun, "198.51.100.2", allowed, 3, true);
            CheckEcho(tun, "198.51.100.2", other, 4, false);
            // 宿主自己的 TUN 网关地址也属于全量池，发送的本机报文必须保留原地址。
            using (var local = new UdpClient(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 0)))
                local.Send(new byte[] { 1 }, new IPEndPoint(IPAddress.Parse(allowed), 45501));

            // 只改隔离环境的系统策略路由。新流须立即使用新出口，无需再次应用 VPN 配置。
            Run("ip", "-4", "route", "replace", "table", "154", other + "/32", "via", "198.18.0.2", "dev", "tvout0");
            CheckEcho(tun, "192.0.2.2", other, 10, true);

            // 同一池在新修订中放宽，旧会话的窄范围仍优先。
            var revised = new ManagedNetworkPlan(plan.Pools,
                [new("198.51.100.2/32", [allowed + "/32"]), new(fullPool, ["0.0.0.0/0"]), new(splitPool, ["0.0.0.0/0"])]);
            await gateway.ApplyAsync(revised, deadline.Token);
            CheckEcho(tun, "198.51.100.2", other, 5, false);
            CheckEcho(tun, "198.51.100.3", other, 6, true);

            // 模拟外部防火墙重载丢表，重启后的执行器要能重新认领原回程并恢复转换。
            Run("nft", "delete", "table", "ip", ManagedNftTable.Name);
            gateway = new LinuxManagedNetwork("tvcheck0", stateDirectory);
            if (!await gateway.ApplyAsync(revised, deadline.Token)) throw new IOException("NAT table drift was not repaired.");
            CheckEcho(tun, "198.51.100.3", other, 7, true);

            // 预检后由外部写入一个冲突前缀，迫使已经开始的路由批次回滚。
            const string added = "198.51.100.32/28", conflict = "198.51.100.48/28";
            var interrupted = revised with { Pools = [.. revised.Pools, added, conflict] };
            bool failed = false;
            try
            {
                await gateway.ApplyAsync(interrupted, () =>
                    Run("ip", "-4", "route", "add", conflict, "dev", "tvout0", "metric", "42752"), deadline.Token);
            }
            catch (ManagedNetworkException ex) when (ex.Code is "network-route-conflict" or "network-command-failed")
            {
                failed = true;
            }
            if (!failed || Run("ip", "-4", "route", "show", "exact", added).Length != 0 ||
                !Run("ip", "-4", "route", "show", "exact", conflict).Contains("dev tvout0", StringComparison.Ordinal))
                throw new IOException("Rollback did not restore the kernel route state.");
            CheckEcho(tun, "192.0.2.3", other, 8, true);
        }
        finally { await gateway.ReleaseAsync(CancellationToken.None); }
        if (await gateway.ReleaseAsync(deadline.Token)) throw new IOException("Release was not idempotent.");
        await CheckSavedGroupsAsync(gateway, tun, stateDirectory, allowed, deadline.Token);
        Console.WriteLine("Managed IPv4 kernel checks passed.");
        return 0;
    }

    private static async Task CheckSavedGroupsAsync(LinuxManagedNetwork gateway, LinuxTunDevice tun,
        string stateDirectory, string allowed, CancellationToken cancellation)
    {
        const string admin = "kernel-check-admin", oldPool = "198.51.100.64/28", newPool = "198.51.100.80/28";
        var store = new VpnStore(Directory.CreateDirectory(Path.Combine(stateDirectory, "group-policy")).FullName);
        store.Migrate();
        store.Setup(new SetupRequest("IPv4 kernel check", 4443, admin,
            Convert.ToHexString(RandomNumberGenerator.GetBytes(16)), "localhost"), out var certificate);
        using var leaf = certificate.TargetCertificate;
        long sessionId = 0;
        var registry = new TunnelRegistry(() => ++sessionId,
            (session, policy, user) => store.StartTunnel(session, policy, user), store.EndTunnel,
            () => throw new IOException("The isolated lease could not be released."));
        var controller = new ManagedNetworkController("managed", "tvcheck0",
            () => ManagedNetworkPlan.Create(store.ReadManagedNetworkGroups(), registry.ManagedNetworkOverrides),
            gateway.ApplyAsync, gateway.ReleaseAsync, (_, _) => { });
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var background = controller.RunAsync(stop.Token);
        try
        {
            // 让实际后台对账发现 SQLite 变更，调用方只保存配置，等待宿主状态更新。
            await WaitForAppliedAsync();
            var request = new GroupRequest("kernel-check-group", oldPool, [], [], [allowed + "/32"], 10, false, 1400, true);
            var group = store.SaveGroup(null, request, admin);
            await WaitForAppliedAsync();
            if (!HasTunRoute(oldPool)) throw new IOException("Saving a group did not install its TUN route.");
            var user = store.SaveUser(null, new UserRequest("kernel-check-user", "User", true, [group.Id],
                Convert.ToHexString(RandomNumberGenerator.GetBytes(16))), admin);
            var identity = store.ValidateVpnAccess(user.Id, group.Name) ?? throw new IOException("Test group is unavailable.");
            var oldLease = registry.Start(identity, "198.18.0.2", out _) ?? throw new IOException("Cannot start the old test lease.");
            CheckEcho(tun, oldLease.Info.Address, allowed, 11, true);

            store.SaveGroup(group.Id, request with { AddressPool = newPool, Revision = group.Revision }, admin);
            await WaitForAppliedAsync();
            string oldHost = oldLease.Info.Address + "/32";
            if (!HasTunRoute(newPool) || !HasTunRoute(oldHost) || HasTunRoute(oldPool))
                throw new IOException("Editing a group did not replace its pool route and retain the old lease route.");
            CheckEcho(tun, oldLease.Info.Address, allowed, 12, true);
            CheckEcho(tun, "198.51.100.82", allowed, 13, true);

            await registry.FinishAsync(oldLease);
            await WaitForAppliedAsync();
            if (HasTunRoute(oldHost) || !HasTunRoute(newPool))
                throw new IOException("Finishing the old lease did not release only its route.");
        }
        finally
        {
            await stop.CancelAsync();
            try { await background; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            await controller.ReleaseAsync(CancellationToken.None);
        }
        Console.WriteLine("Saved group and changed pool applied automatically, including old lease route and NAT until disconnect.");

        static bool HasTunRoute(string network) =>
            Run("ip", "-4", "route", "show", "exact", network).Contains("dev tvcheck0", StringComparison.Ordinal);

        async Task WaitForAppliedAsync()
        {
            // 状态查询只读期望计划，不执行内核命令。
            for (;;)
            {
                var status = controller.ReadStatus();
                if (status.State == "applied") return;
                if (status.State == "failed") throw new IOException($"Managed group apply failed: {status.Reason}.");
                await Task.Delay(100, cancellation);
            }
        }
    }

    private static string Run(string tool, params string[] arguments)
    {
        var start = new ProcessStartInfo(tool) { RedirectStandardOutput = true, UseShellExecute = false };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new IOException($"Cannot run isolated {tool} check.");
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0) throw new IOException($"Isolated {tool} check failed.");
        return output.Trim();
    }

    private static void CheckEcho(LinuxTunDevice tun, string source, string destination, ushort id, bool expected)
    {
        // 固定测试对端的 ICMP Echo。每个探针使用独立标识，内核会为它选择新的 conntrack 映射。
        byte[] data = new byte[28];
        data[0] = 0x45;
        data[8] = 64;
        data[9] = 1;
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(2), (ushort)data.Length);
        var from = IPAddress.Parse(source).GetAddressBytes();
        var to = IPAddress.Parse(destination).GetAddressBytes();
        from.CopyTo(data, 12);
        to.CopyTo(data, 16);
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(10), Checksum(data.AsSpan(0, 20)));
        data[20] = 8;
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(24), id);
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(22), Checksum(data.AsSpan(20)));
        if (!tun.TryWrite(data)) throw new IOException("Cannot send isolated echo.");
        var watch = Stopwatch.StartNew();
        byte[] reply = new byte[2048];
        bool received = false;
        while (watch.Elapsed < TimeSpan.FromSeconds(2))
        {
            if (tun.ReadPacket(reply) >= data.Length && reply[0] == 0x45 && reply[9] == 1 && reply[20] == 0 &&
                reply.AsSpan(12, 4).SequenceEqual(to) && reply.AsSpan(16, 4).SequenceEqual(from) &&
                BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(24)) == id)
            {
                received = true;
                break;
            }
        }
        if (received != expected) throw new IOException($"Unexpected echo result for {source} to {destination}.");
    }

    private static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i < bytes.Length; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes[i..]);
        while (sum > ushort.MaxValue) sum = (sum & ushort.MaxValue) + (sum >> 16);
        return (ushort)~sum;
    }
}
