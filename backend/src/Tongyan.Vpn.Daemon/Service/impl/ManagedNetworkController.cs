using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed record ManagedNatRule(string Source, string[] Destinations);
internal enum NetworkAuditEvent { ApplyRequested, Applied, ApplyFailed, ReleaseRequested, Released, ReleaseFailed }
internal sealed record ManagedNetworkPlan(string[] Pools, ManagedNatRule[] NatRules)
{
    // 正常组的最大展开量为 256 × (128 个目标 + 一个结束规则 + 一个路由)。
    // 为旧策略例外预留空间，限制单批内核表达式；同策略在线会话数量不影响此预算。
    internal const int MaxEntries = 65536;
    internal bool SameAs(ManagedNetworkPlan other) =>
        Pools.AsSpan().SequenceEqual(other.Pools) && NatRules.Length == other.NatRules.Length &&
        NatRules.Zip(other.NatRules).All(pair => pair.First.Source == pair.Second.Source &&
            pair.First.Destinations.AsSpan().SequenceEqual(pair.Second.Destinations));

    internal static ManagedNetworkPlan Create(IReadOnlyList<GroupInfo> groups,
        Func<IReadOnlyDictionary<string, GroupInfo>, IReadOnlyList<(string Address, GroupInfo Group)>> readOverrides)
    {
        if (groups.Count > 256) throw new ManagedNetworkException("plan-limit");
        var active = groups.Where(g => g.Enabled).ToDictionary(g => g.Id);
        var pools = active.Values.Select(g => g.AddressPool).ToHashSet(StringComparer.Ordinal);
        var rules = new List<ManagedNatRule>();
        int available = MaxEntries - pools.Count;
        void AddRule(string source, string[] destinations)
        {
            int entries = destinations.Contains("0.0.0.0/0", StringComparer.Ordinal) ? 1 : destinations.Length + 1;
            if (entries > available) throw new ManagedNetworkException("plan-limit");
            available -= entries;
            rules.Add(new(source, destinations));
        }
        foreach (var lease in readOverrides(active).OrderBy(item => item.Address, StringComparer.Ordinal))
        {
            string host = lease.Address + "/32";
            // 原地址池不再使用时只保留该租约的回程；同池变更仅需 /32 NAT 策略优先级。
            if (!pools.Contains(lease.Group.AddressPool) && pools.Add(host)) available--;
            AddRule(host, lease.Group.AllowedNetworks);
        }
        foreach (var group in active.Values.OrderBy(g => g.AddressPool, StringComparer.Ordinal))
            AddRule(group.AddressPool, group.AllowedNetworks);
        return new(pools.Order(StringComparer.Ordinal).ToArray(), rules.ToArray());
    }
}

internal sealed class ManagedNetworkController
{
    private readonly SemaphoreSlim serial = new(1, 1);
    private readonly Func<ManagedNetworkPlan> readPlan;
    private readonly Func<ManagedNetworkPlan, Action, CancellationToken, Task<bool>> apply;
    private readonly Func<CancellationToken, Task<bool>> release;
    private readonly Action<NetworkAuditEvent, string> audit;
    private readonly TimeProvider clock;
    private readonly string? configurationError;
    private ManagedNetworkStatus status;
    private ManagedNetworkPlan? applied;
    private ManagedNetworkPlan? requested;
    private Dictionary<string, string[]> rules = new(StringComparer.Ordinal);
    private HashSet<string> routes = new(StringComparer.Ordinal);
    private long verified;

    internal ManagedNetworkController(string? configuredMode, string tun, Func<ManagedNetworkPlan> readPlan,
        Func<ManagedNetworkPlan, Action, CancellationToken, Task<bool>> apply, Func<CancellationToken, Task<bool>> release,
        Action<NetworkAuditEvent, string> audit, TimeProvider? clock = null)
    {
        this.readPlan = readPlan;
        this.apply = apply;
        this.release = release;
        this.audit = audit;
        this.clock = clock ?? TimeProvider.System;
        string mode = configuredMode ?? "manual";
        bool manual = mode == "manual";
        string? safeTun = LinuxManagedNetwork.IsValidInterface(tun) ? tun : null;
        configurationError = mode is not ("manual" or "managed") ? "invalid-mode" :
            !manual && safeTun == null ? "invalid-interface" : null;
        // Linux 按每个目标的实际路由选择出口，同一组可以同时经多个接口转发。
        status = new(manual ? "manual" : "managed", manual ? "manual" : configurationError == null ? "pending" : "failed",
            safeTun, null, configurationError, 0, 0, null);
    }

    internal ManagedNetworkStatus Status() => Volatile.Read(ref status);

    internal ManagedNetworkStatus ReadStatus()
    {
        var observed = Status();
        if (observed.State != "applied") return observed;
        try
        {
            // 管理员可刚保存、恢复或通过 MCP 更新策略。只读查询比较当前期望状态，
            // 既不等待 Linux 命令，也不把下一轮对账前尚未同步的配置显示为已应用。
            var desired = readPlan();
            var confirmed = Volatile.Read(ref applied);
            observed = Status();
            if (observed.State != "applied") return observed;
            return confirmed != null && ReferenceEquals(confirmed, Volatile.Read(ref applied)) && desired.SameAs(confirmed)
                ? observed : observed with { State = "pending", Reason = null };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return Status() with { State = "failed", Reason = ex is ManagedNetworkException fault ? fault.Code : "policy-read-failed" };
        }
    }

    internal async Task RunAsync(CancellationToken token)
    {
        if (Status().Mode == "manual")
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return;
        }
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5), clock);
        do { await ReconcileAsync(token); } while (await timer.WaitForNextTickAsync(token));
    }

    internal async Task ReconcileAsync(CancellationToken token)
    {
        if (Status().Mode == "manual") return;
        await serial.WaitAsync(token);
        try { await ReconcileLockedAsync(token); }
        finally { serial.Release(); }
    }

    internal async Task<bool> PrepareConnectionAsync(TunnelConnection connection, CancellationToken token)
    {
        if (Status().Mode == "manual") return true;
        await serial.WaitAsync(token);
        try
        {
            if (status.State == "failed") return false; // 失败由后台定期重试，避免每次登录触发特权命令。
            string host = connection.Info.Address + "/32", pool = connection.Group.AddressPool;
            bool Matches() => (routes.Contains(pool) || routes.Contains(host)) &&
                (rules.TryGetValue(host, out var allowed) || rules.TryGetValue(pool, out allowed)) &&
                allowed.AsSpan().SequenceEqual(connection.Group.AllowedNetworks);
            if (!Matches()) await ReconcileLockedAsync(token);
            return status.State == "applied" && Matches();
        }
        finally { serial.Release(); }
    }

    internal async Task<string> RenameTunAsync(string previous, string next, Func<string?> readName,
        Func<string, string, CancellationToken, Task<string>> rename, Action<string> bind, CancellationToken token)
    {
        await serial.WaitAsync(token);
        try
        {
            if (status.Tun != previous || readName() != previous) return "TUN_STATE_CONFLICT";
            if (configurationError != null) return "TUN_RENAME_UNAVAILABLE";
            // 已经开始操作后独立限时，浏览器退出不能打断旧归属清理、应用和回滚。
            using var attempt = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            bool managed = status.Mode == "managed";
            if (managed)
            {
                Volatile.Write(ref status, status with { State = "pending", Reason = null });
                if (!await TryReleaseForRename(attempt.Token))
                {
                    using var restore = new CancellationTokenSource(TimeSpan.FromSeconds(22));
                    return await Activate(previous, restore.Token) ? "TUN_RENAME_FAILED" : "TUN_ROLLBACK_FAILED";
                }
            }

            string result = await rename(previous, next, attempt.Token);
            if (result == "OK" && await Activate(next, attempt.Token)) return "OK";
            using var rollback = new CancellationTokenSource(TimeSpan.FromSeconds(22));
            string? actual = readName();
            if (actual == next)
            {
                // 新名称下的归属必须先释放，逆向切换后才能恢复旧名称的托管计划。
                if (managed && status.Tun == next && !await TryReleaseForRename(rollback.Token) ||
                    await rename(next, previous, rollback.Token) != "OK")
                {
                    Fail("network-rollback-failed");
                    return "TUN_ROLLBACK_FAILED";
                }
            }
            if (readName() != previous || !await Activate(previous, rollback.Token))
            {
                Fail("network-rollback-failed");
                return "TUN_ROLLBACK_FAILED";
            }
            return result == "OK" ? "TUN_RENAME_FAILED" : result;

            async Task<bool> Activate(string name, CancellationToken command)
            {
                bind(name);
                Volatile.Write(ref applied, null);
                requested = null;
                Volatile.Write(ref status, status with { Tun = name, State = managed ? "pending" : "manual",
                    Reason = null, LastAppliedAt = null, Pools = 0, NatRules = 0 });
                if (!managed) return true;
                try { await ReconcileLockedAsync(command); }
                catch (OperationCanceledException) when (command.IsCancellationRequested) { return false; }
                return status.State == "applied";
            }
        }
        finally { serial.Release(); }
    }

    private async Task<bool> TryReleaseForRename(CancellationToken token)
    {
        try { await ReleaseAsync(token, "tun-rename"); return true; }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }

    private async Task ReconcileLockedAsync(CancellationToken token)
    {
        string stage = "policy-read-failed";
        try
        {
            if (configurationError != null) throw new ManagedNetworkException(configurationError);
            var plan = readPlan();
            bool planChanged = applied == null || !plan.SameAs(applied);
            bool needsAudit = planChanged || status.State != "applied";
            // 同一计划也周期性检查内核实际状态，覆盖外部防火墙重载和路由漂移。
            if (!needsAudit && clock.GetElapsedTime(verified) < TimeSpan.FromSeconds(30)) return;
            string counts = $"pools={plan.Pools.Length} natRules={plan.NatRules.Length}";
            bool requestWritten = false;
            void BeforeChange()
            {
                if (requestWritten) return;
                Volatile.Write(ref status, status with { State = "pending", Reason = null });
                try { audit(NetworkAuditEvent.ApplyRequested, counts); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { throw new ManagedNetworkException("audit-unavailable"); }
                requested = plan;
                requestWritten = true;
            }
            if (needsAudit && (requested == null || !plan.SameAs(requested))) BeforeChange();
            stage = "apply-failed";
            // 执行器在发现漂移且即将首次写入时调用。无变动的例行核对不制造审计。
            bool changed = await apply(plan, BeforeChange, token);
            stage = "audit-unavailable";
            if (needsAudit || changed) audit(NetworkAuditEvent.Applied, counts);
            if (needsAudit)
            {
                rules = plan.NatRules.ToDictionary(rule => rule.Source, rule => rule.Destinations, StringComparer.Ordinal);
                routes = plan.Pools.ToHashSet(StringComparer.Ordinal);
                Volatile.Write(ref applied, plan);
            }
            verified = clock.GetTimestamp();
            auditedFailure = null;
            requested = null;
            Volatile.Write(ref status, status with { State = "applied", Reason = null, Pools = plan.Pools.Length,
                NatRules = plan.NatRules.Length, LastAppliedAt = changed || status.LastAppliedAt == null ? clock.GetUtcNow() : status.LastAppliedAt });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !(ex is OperationCanceledException && token.IsCancellationRequested))
        {
            Fail(ex is ManagedNetworkException fault ? fault.Code : stage);
        }
    }

    private string? auditedFailure;
    private void Fail(string reason)
    {
        if (auditedFailure != reason)
        {
            try { audit(NetworkAuditEvent.ApplyFailed, reason); auditedFailure = reason; }
            catch (Exception ex) when (ex is not OutOfMemoryException) { reason = "audit-unavailable"; }
        }
        Volatile.Write(ref status, status with { State = "failed", Reason = reason });
    }

    internal async Task ReleaseAsync(CancellationToken token, string reason = "daemon-stop")
    {
        if (Status().Mode == "manual" || configurationError != null) return;
        // 宿主在连接和对账任务排空后才调用。失败保持已登记的归属，允许随后重试。
        audit(NetworkAuditEvent.ReleaseRequested, reason);
        try
        {
            bool changed = await release(token);
            audit(NetworkAuditEvent.Released, changed ? "rules-released" : "already-released");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // 退出时 host 本身已取消，单独保留清理超时故障，防止最外层当作正常停机吞掉。
            audit(NetworkAuditEvent.ReleaseFailed, "network-command-timeout");
            throw new ManagedNetworkException("network-command-timeout");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            audit(NetworkAuditEvent.ReleaseFailed, ex is ManagedNetworkException fault ? fault.Code : "release-failed");
            throw;
        }
    }
}
