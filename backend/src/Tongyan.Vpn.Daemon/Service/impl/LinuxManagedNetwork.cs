using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class ManagedNetworkException(string code) : InvalidOperationException(code)
{
    public string Code { get; } = code;
}

internal sealed class LinuxManagedNetwork(string tun,
    Func<string, string[], string?, CancellationToken, Task<string>> execute,
    Func<CancellationToken, Task<string>> readForwarding, IManagedRouteJournal journal)
{
    internal LinuxManagedNetwork(string tun, string stateDirectory) : this(tun, ExecuteAsync,
        token => File.ReadAllTextAsync("/proc/sys/net/ipv4/ip_forward", token), new ManagedRouteJournal(stateDirectory, tun)) { }

    private const string Protocol = "242", Metric = "42752";
    private readonly SemaphoreSlim gate = new(1);
    internal static bool IsValidInterface(string? name) => name is { Length: >= 1 and <= 15 } &&
        name is not "." and not ".." && name[0] != '-' &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    internal static bool Cidr(string? value, bool allowDefault) => IPNetwork.TryParse(value, out var n) &&
        n.BaseAddress.AddressFamily == AddressFamily.InterNetwork && n.ToString() == value && (allowDefault || n.PrefixLength > 0);

    internal Task<bool> ApplyAsync(ManagedNetworkPlan plan, CancellationToken token) => ReconcileAsync(plan, null, token);
    internal Task<bool> ApplyAsync(ManagedNetworkPlan plan, Action beforeChange, CancellationToken token) => ReconcileAsync(plan, beforeChange, token);
    internal Task<bool> ReleaseAsync(CancellationToken token) => ReconcileAsync(null, null, token);

    private async Task<bool> ReconcileAsync(ManagedNetworkPlan? plan, Action? beforeChange, CancellationToken token)
    {
        await gate.WaitAsync(token);
        try
        {
            if (!IsValidInterface(tun)) throw new ManagedNetworkException("network-interface-invalid");
            if (plan != null)
            {
                if (plan.Pools.Any(p => !Cidr(p, false)) ||
                    plan.NatRules.Any(r => !Cidr(r.Source, false) || r.Destinations.Any(d => !Cidr(d, true))))
                    throw new ManagedNetworkException("network-plan-invalid");
                if ((await readForwarding(token)).Trim() != "1") throw new ManagedNetworkException("network-forwarding-disabled");
                await CheckTunAsync(token);
            }
            var claims = journal.Load();
            var previous = await ReadTableAsync(token);
            if (previous != null && !previous.Routes.IsSubsetOf(claims))
                throw new ManagedNetworkException("network-ownership-invalid");
            if (plan == null && previous == null && claims.Count == 0) return false;
            var routes = await ReadRoutesAsync(token);
            var planned = PlanRoutes(plan?.Pools ?? [], claims, routes);
            var desired = plan == null ? null : ManagedNftTable.Desired(tun, planned.Owned, plan.NatRules);
            bool updateTable = !Equivalent(previous, desired);
            if (!updateTable && planned.Changes.Count == 0 && claims.SetEquals(planned.Owned)) return false;
            string batch = ManagedNftTable.Batch(previous, desired);
            if (updateTable) await execute("nft", ["-c", "-j", "-f", "-"], batch, token);
            token.ThrowIfCancellationRequested();
            beforeChange?.Invoke();
            var intent = claims.Union(planned.Owned).ToHashSet(StringComparer.Ordinal);
            // 先记下新增与原有的归属，跨进程崩溃时按内核三元组重新判断实际完成的操作。
            if (!claims.SetEquals(intent)) journal.Save(intent);
            var applied = new List<RouteChange>();
            bool tableSubmitted = false;
            try
            {
                foreach (var change in planned.Changes)
                {
                    token.ThrowIfCancellationRequested();
                    // 单条系统变更不可被调用方中途打断；工具自身有超时，随后执行逆操作。
                    try { await ChangeRouteAsync(change, CancellationToken.None); }
                    catch (ManagedNetworkException e) when (e.Code == "network-command-timeout")
                    {
                        if (await HasTaggedAsync(change.Pool, CancellationToken.None) == change.Add) applied.Add(change);
                        throw;
                    }
                    applied.Add(change);
                }
                if (applied.Count > 0)
                {
                    var checkedRoutes = PlanRoutes(plan?.Pools ?? [], intent, await ReadRoutesAsync(token));
                    if (checkedRoutes.Changes.Count != 0 || !checkedRoutes.Owned.SetEquals(planned.Owned))
                        throw new ManagedNetworkException("network-route-conflict");
                }
                token.ThrowIfCancellationRequested();
                if (updateTable)
                {
                    tableSubmitted = true;
                    await execute("nft", ["-j", "-f", "-"], batch, CancellationToken.None);
                    var installed = await ReadTableAsync(CancellationToken.None);
                    if (!Equivalent(installed, desired)) throw new ManagedNetworkException("network-command-failed");
                }
                if (!planned.Owned.SetEquals(intent)) journal.Save(planned.Owned);
                return true;
            }
            catch
            {
                // nft 是单事务；超时/复核失败时重新读取句柄，仅在本次事务确实取代了旧表时恢复。
                bool rollbackFailed = false;
                if (tableSubmitted)
                    try
                    {
                        var live = await ReadTableAsync(CancellationToken.None);
                        if (!Equivalent(live, previous))
                        {
                            if (live != null && previous?.Handle == live.Handle) throw new ManagedNetworkException("network-table-conflict");
                            if (live == null && desired != null && previous != null) throw new ManagedNetworkException("network-table-conflict");
                            if (live != null && desired == null) throw new ManagedNetworkException("network-table-conflict");
                            await execute("nft", ["-j", "-f", "-"], ManagedNftTable.Batch(live, previous), CancellationToken.None);
                            if (!Equivalent(await ReadTableAsync(CancellationToken.None), previous)) rollbackFailed = true;
                        }
                    }
                    catch (Exception) { rollbackFailed = true; }
                foreach (var change in applied.AsEnumerable().Reverse())
                    try
                    {
                        if (await HasTaggedAsync(change.Pool, CancellationToken.None) == change.Add)
                            await ChangeRouteAsync(change with { Add = !change.Add }, CancellationToken.None);
                    }
                    catch (Exception) { rollbackFailed = true; }
                if (rollbackFailed) throw new ManagedNetworkException("network-rollback-failed");
                if (!claims.SetEquals(intent) || !planned.Owned.SetEquals(intent)) journal.Save(claims);
                throw;
            }
        }
        catch (Exception ex) when (ex is JsonException or FormatException or IOException or UnauthorizedAccessException ||
            ex is InvalidOperationException and not ManagedNetworkException)
        {
            throw new ManagedNetworkException("network-command-failed");
        }
        finally { gate.Release(); }
    }

    private static bool Equivalent(ManagedNftTable? first, ManagedNftTable? second) =>
        first == null ? second == null : second != null && first.SameAs(second);

    private async Task<JsonArray> QueryAsync(string tool, string[] args, CancellationToken token)
    {
        var json = JsonNode.Parse(await execute(tool, args, null, token));
        return (tool == "nft" ? json?["nftables"] : json)?.AsArray() ?? throw new ManagedNetworkException("network-command-failed");
    }

    private async Task<ManagedNftTable?> ReadTableAsync(CancellationToken token)
    {
        var tables = await QueryAsync("nft", ["-j", "list", "tables", "ip"], token);
        if (!ManagedNftTable.Listed(tables)) return null;
        return ManagedNftTable.Read(await QueryAsync("nft", ["-j", "-a", "list", "table", "ip", ManagedNftTable.Name], token), tun);
    }

    private async Task CheckTunAsync(CancellationToken token)
    {
        var links = await QueryAsync("ip", ["-j", "-d", "link", "show", "type", "tun"], token);
        var source = links.FirstOrDefault(i => (string?)i?["ifname"] == tun);
        if (source?["flags"] is not JsonArray flags || !flags.Any(f => (string?)f == "UP") ||
            (string?)source["operstate"] is ("DOWN" or "LOWERLAYERDOWN" or "NOTPRESENT") ||
            (string?)source["linkinfo"]?["info_kind"] != "tun" ||
            (string?)source?["linkinfo"]?["info_data"]?["type"] != "tun") throw new ManagedNetworkException("network-interface-invalid");
    }

    private sealed record Route(IPNetwork Prefix, bool Direct, bool Tagged);
    private sealed record RouteChange(string Pool, bool Add);

    private async Task<List<Route>> ReadRoutesAsync(CancellationToken token)
    {
        var entries = await QueryAsync("ip", ["-j", "-N", "-4", "route", "show", "table", "main"], token);
        var result = new List<Route>();
        foreach (var entry in entries)
        {
            string? dst = (string?)entry?["dst"];
            if (dst is null or "default" or "0.0.0.0/0") continue;
            if (!dst.Contains('/')) dst += "/32";
            if (!Cidr(dst, false)) throw new ManagedNetworkException("network-command-failed");
            bool direct = (string?)entry!["dev"] == tun && entry["gateway"] == null && entry["via"] == null &&
                entry["nhid"] == null && entry["nexthops"] == null && entry["multipath"] == null &&
                entry["type"]?.ToString() is (null or "unicast" or "1") && entry["scope"]?.ToString() is ("link" or "253");
            bool tagged = direct && entry["protocol"]?.ToString() == Protocol && entry["metric"]?.ToString() == Metric;
            result.Add(new(IPNetwork.Parse(dst), direct, tagged));
        }
        return result;
    }

    private (HashSet<string> Owned, List<RouteChange> Changes) PlanRoutes(string[] wanted,
        HashSet<string> old, List<Route> routes)
    {
        var owned = new HashSet<string>(StringComparer.Ordinal);
        var changes = new List<RouteChange>();
        var desired = wanted.ToHashSet(StringComparer.Ordinal);
        foreach (string pool in desired)
        {
            var network = IPNetwork.Parse(pool);
            var exact = routes.Where(r => r.Prefix == network).ToArray();
            // 拒绝压过或吞掉其他接口已登记的明确网段；默认路由不是冲突。
            if (routes.Any(r => !r.Direct && (r.Prefix.Contains(network.BaseAddress) || network.Contains(r.Prefix.BaseAddress))) ||
                exact.Length > 1) throw new ManagedNetworkException("network-route-conflict");
            if (exact.Length == 1)
            {
                if (exact[0].Tagged && old.Contains(pool)) owned.Add(pool);
                // 同设备、同前缀的外部路由可以复用，绝不登记其所有权。
                continue;
            }
            // 允许复用通向同一 TUN 的直连大网段，正在退役的旧托管路由不参与覆盖判定。
            if (routes.Any(r => r.Direct && r.Prefix.PrefixLength < network.PrefixLength && r.Prefix.Contains(network.BaseAddress)
                && !(r.Tagged && old.Contains(r.Prefix.ToString()) && !desired.Contains(r.Prefix.ToString())))) continue;
            owned.Add(pool);
            changes.Add(new(pool, true));
        }
        foreach (string pool in old.Except(owned))
            if (routes.Any(r => r.Prefix.ToString() == pool && r.Tagged)) changes.Add(new(pool, false));
        return (owned, changes);
    }

    private async Task<bool> HasTaggedAsync(string pool, CancellationToken token) =>
        (await ReadRoutesAsync(token)).Any(r => r.Prefix.ToString() == pool && r.Tagged);

    private Task<string> ChangeRouteAsync(RouteChange change, CancellationToken token) =>
        execute("ip", ["-4", "route", change.Add ? "add" : "del", change.Pool, "dev", tun,
            "table", "main", "scope", "link", "proto", Protocol, "metric", Metric], null, token);

    // 仅系统管理目录中的固定工具和独立参数。始终并发排空输出，错误只通过有限状态码对外传递。
    private static async Task<string> ExecuteAsync(string tool, string[] arguments, string? input, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        string? path = new[] { "/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/" }.Select(d => d + tool).FirstOrDefault(File.Exists);
        if (path == null) throw new ManagedNetworkException("network-command-failed");
        using var process = new Process { StartInfo = new ProcessStartInfo(path) {
            UseShellExecute = false, RedirectStandardInput = input != null, RedirectStandardOutput = true, RedirectStandardError = true } };
        foreach (string arg in arguments) process.StartInfo.ArgumentList.Add(arg);
        bool started = false;
        try
        {
            token.ThrowIfCancellationRequested();
            started = process.Start();
            if (!started) throw new ManagedNetworkException("network-command-failed");
            var output = ReadOutputAsync(process.StandardOutput, deadline.Token);
            var error = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
            if (input != null)
            {
                await process.StandardInput.WriteAsync(input.AsMemory(), deadline.Token);
                process.StandardInput.Close();
            }
            await process.WaitForExitAsync(deadline.Token);
            await error;
            string result = await output;
            if (process.ExitCode != 0) throw new ManagedNetworkException("network-command-failed");
            return result;
        }
        catch (OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            throw new ManagedNetworkException("network-command-timeout");
        }
        catch (Win32Exception) { throw new ManagedNetworkException("network-command-failed"); }
        finally
        {
            if (started && !process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2)); }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or TimeoutException) { }
            }
        }
    }

    private static async Task<string> ReadOutputAsync(StreamReader reader, CancellationToken token)
    {
        const int limit = 64 * 1024 * 1024;
        var text = new StringBuilder();
        var buffer = new char[8192];
        bool overflow = false;
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), token)) != 0)
        {
            if (text.Length > limit - count) overflow = true;
            if (!overflow) text.Append(buffer, 0, count);
        }
        // 超限后仍排空管道，工具可以正常退出；不向日志泄漏宿主状态或命令错误原文。
        return overflow ? throw new ManagedNetworkException("network-command-failed") : text.ToString();
    }
}
