using System.Buffers;
using System.Diagnostics.Metrics;
using System.Globalization;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Protocol;
using Tongyan.Vpn.Session;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal enum TunnelAdmission { Accepted, PolicyDenied, ServerBusy, PoolExhausted, StaticAddressBusy, AccountAlreadyConnected }

internal sealed class TunnelRegistry(Func<long> newId, Action<TunnelSessionInfo, int, int> recordStart,
    Action<TunnelSessionInfo, string, bool?> recordEnd, Action storageFailure, SessionResourceAudit? resourceAudit,
    DaemonActivities? activities = null, TrafficMeter? traffic = null, ArrayPool<byte>? framePool = null,
    int sendQueueFrames = SendQueueOptions.DefaultFrames, SendBufferBudget? sendBufferBudget = null,
    bool waitOnSingleTunQueue = false)
{
    internal TunnelRegistry(Func<long> newId, Action<TunnelSessionInfo, int, int> recordStart,
        Action<TunnelSessionInfo, string> recordEnd, Action storageFailure, DaemonActivities? activities = null,
        TrafficMeter? traffic = null, ArrayPool<byte>? framePool = null,
        int sendQueueFrames = SendQueueOptions.DefaultFrames, SendBufferBudget? sendBufferBudget = null,
        bool waitOnSingleTunQueue = false)
        : this(newId, recordStart, (session, reason, _) => recordEnd(session, reason), storageFailure, null, activities,
            traffic, framePool, sendQueueFrames, sendBufferBudget, waitOnSingleTunQueue) { }

    private readonly int dataQueueCapacity = SendQueueOptions.Validate(sendQueueFrames);
    private bool useLargerSingleQueue;
    internal RecentSendDiagnostics RecentDiagnostics { get; } = new();
    private readonly object gate = new();
    private readonly Dictionary<uint, TunnelConnection> byAddress = [];
    private readonly Dictionary<string, TunnelConnection> byId = [];
    private readonly LinkedList<TunnelConnection> online = [];
    private readonly Guid mapInstance = Guid.NewGuid();
    private long onlineGeneration;
    private readonly SingleTunQueueWait tunWait = new();
    private bool singleTunWaitEnabled = waitOnSingleTunQueue, tunStopping;
    private readonly TunReadBackpressure readPressure = new();
    private bool readPressureEnabled;
    private TunnelConnection? readPressureOwner;
    private TunnelConnection? pendingTunConnection;
    private TaskCompletionSource? pendingTunFinished;
    private readonly Dictionary<string, (string GroupId, Ipv4Pool Pool, IReadOnlySet<uint> Reserved)> exhausted = [];
    // 固定地址建连需先完成首条租约提交，后续设备才能申请动态地址。分桶锁不阻塞普通动态接入或包转发。
    private readonly object[] staticAdmissionLocks = Enumerable.Range(0, 64).Select(_ => new object()).ToArray();
    private static readonly Meter TunMeter = new("Tongyan.Vpn.Daemon.Tun");
    private static long invalidPackets, unleasedPackets;
    // 由采集器读取累计量。包处理线程只增计数，不在注册表锁内调用外部指标订阅者。
    private static readonly ObservableCounter<long> UnmappedPackets = TunMeter.CreateObservableCounter(
        "vpn.tun.unmapped_packets", () => new Measurement<long>[] {
            new(Interlocked.Read(ref invalidPackets), new KeyValuePair<string, object?>("reason", "invalid-ipv4")),
            new(Interlocked.Read(ref unleasedPackets), new KeyValuePair<string, object?>("reason", "no-active-lease"))
        }, "{packet}");

    private bool storageHealthy = true;
    private bool authorizationFailed;

    internal TunnelConnection? Start(VpnIdentity identity, string source, out TunnelAdmission result, bool waitForConnect = false)
    {
        if (identity.StaticIpv4Address is not uint address) return Admit(identity, source, out result, waitForConnect);
        lock (staticAdmissionLocks[address % (uint)staticAdmissionLocks.Length])
            return Admit(identity, source, out result, waitForConnect);
    }

    private TunnelConnection? Admit(VpnIdentity identity, string source, out TunnelAdmission result, bool waitForConnect)
    {
        var group = identity.Group;
        result = TunnelAdmission.PolicyDenied;
        if (!group.Enabled || group.AllowedNetworks.Length == 0 ||
            !Ipv4Pool.TryParse(group.AddressPool, out var pool) ||
            !VpnPeerPolicy.TryCreate(identity, out var peerPolicy)) return null;
        TunnelConnection connection;
        lock (gate)
        {
            if (!storageHealthy) { result = TunnelAdmission.ServerBusy; return null; }
            result = SelectAddress(identity, pool, out var address);
            if (result != TunnelAdmission.Accepted) return null;
            if (!Ipv4Policy.TryCreate(address, group.AllowedNetworks, out var policy))
            {
                result = TunnelAdmission.PolicyDenied;
                return null;
            }
            var info = new TunnelSessionInfo(newId().ToString(CultureInfo.InvariantCulture), identity.UserId,
                identity.Username, group.Name, address, source, DateTimeOffset.UtcNow, 0, 0) { GroupId = group.Id };
            var access = new VpnPeerAccess(identity.UserRevision, group.AllowIntraGroupAccess,
                identity.AllowIntraGroupAccess, identity.AllowCrossGroupAccess);
            connection = new(info, group, policy, pool.Netmask, peerPolicy, access, activities, traffic, framePool,
                dataQueueCapacity, sendBufferBudget);
            byId.Add(info.Id, connection);
            byAddress.Add(policy.AssignedAddress, connection);
        }
        try
        {
            // 租约和会话历史都提交成功后才允许 CONNECT 成功。
            recordStart(connection.Info, group.Revision, identity.UserRevision);
            connection.ResourceAudit = resourceAudit?.Start(connection.Info.Id);
            if (!waitForConnect) ConfirmConnected(connection);
            result = TunnelAdmission.Accepted;
            return connection;
        }
        catch
        {
            lock (gate)
            {
                connection.Lifetime.BeginDisconnect();
                connection.Lifetime.Complete();
                Remove(connection);
            }
            connection.CloseOutbound();
            connection.Stop.Dispose();
            throw;
        }
    }

    // 调用方持有注册表锁，从确认地址归属到登记内存租约之间其他连接不能抢先占用。
    private TunnelAdmission SelectAddress(VpnIdentity identity, Ipv4Pool pool, out string address)
    {
        address = "";
        var group = identity.Group;
        if (identity.StaticIpv4Address is uint preferred)
        {
            if (!byAddress.TryGetValue(preferred, out var holder))
                return pool.TryGetAssignableAddress(preferred, out address) ? TunnelAdmission.Accepted : TunnelAdmission.PolicyDenied;
            if (holder.Info.UserId != identity.UserId || holder.Group.Id != group.Id) return TunnelAdmission.StaticAddressBusy;
            if (!identity.AllowMultiLogin) return TunnelAdmission.AccountAlreadyConnected;
        }
        if (pool.TryAllocateAddress(ip => byAddress.ContainsKey(ip) || identity.ReservedIpv4Addresses.Contains(ip), out address))
        {
            // 管理员释放预留地址后，即使期间没有隧道下线，动态池也可能恢复。
            if (exhausted.Remove(group.AddressPool))
                activities?.Event("vpn-pool", "pool.recovered", 5, ("groupId", group.Id));
            return TunnelAdmission.Accepted;
        }
        if (activities != null && exhausted.TryAdd(group.AddressPool, (group.Id, pool, identity.ReservedIpv4Addresses)))
            activities.Event("vpn-pool", "pool.exhausted", 3, ("groupId", group.Id), ("policyRevision", group.Revision.ToString()));
        return TunnelAdmission.PoolExhausted;
    }

    internal void ConfirmConnected(TunnelConnection connection, bool tunReadBackpressureEligible = false)
    {
        lock (gate)
        {
            if (!connection.Lifetime.MarkOnline()) return;
            connection.TunReadBackpressureEligible = tunReadBackpressureEligible;
            connection.OnlineNode = online.AddLast(connection);
            onlineGeneration++;
            if (useLargerSingleQueue)
            {
                if (online.Count == 1) connection.SetSendQueueCapacity(256);
                else if (online.Count == 2) online.First!.Value.SetSendQueueCapacity(dataQueueCapacity);
            }
            if (online.Count == 2 && tunWait.Active) tunWait.Notify();
            RefreshTunReadBackpressure();
            if (online.Count == 1) traffic?.SetClientsOnline(true);
        }
    }

    private void BeginDisconnect(TunnelConnection current)
    {
        current.Lifetime.BeginDisconnect();
        if (current.OnlineNode is not { } node) return;
        online.Remove(node);
        onlineGeneration++;
        current.OnlineNode = null;
        if (useLargerSingleQueue && online.Count == 1) online.First!.Value.SetSendQueueCapacity(256);
        if (tunWait.Active) tunWait.Notify();
        RefreshTunReadBackpressure();
        if (online.Count == 0) traffic?.SetClientsOnline(false);
    }

    internal void SetSendQueueCapacity(int frames)
    {
        if (frames is not (128 or 256)) throw new ArgumentOutOfRangeException(nameof(frames));
        lock (gate)
        {
            // 只在显式试验环境为唯一在线会话借用额外槽位，其他启动容量仍按部署值运行。
            if (dataQueueCapacity != 128) return;
            useLargerSingleQueue = frames == 256;
            if (online.Count == 1) online.First!.Value.SetSendQueueCapacity(frames);
            RefreshTunReadBackpressure();
        }
    }

    internal void SetSingleTunQueueWait(bool enabled)
    {
        lock (gate)
        {
            singleTunWaitEnabled = enabled;
            if (!enabled && tunWait.Active) tunWait.Notify();
            RefreshTunReadBackpressure();
        }
    }

    internal void SetTunReadBackpressure(bool enabled)
    {
        lock (gate)
        {
            readPressureEnabled = enabled;
            RefreshTunReadBackpressure();
        }
    }

    // 每次改变在线集合、容量、旧队满等待或停止状态时同步重验。先取消旧归属，阻止迟到的出队跨会话唤醒。
    private void RefreshTunReadBackpressure()
    {
        var sole = online.Count == 1 ? online.First!.Value : null;
        var next = readPressureEnabled && !tunStopping && !singleTunWaitEnabled && !useLargerSingleQueue &&
            dataQueueCapacity == 128 && sole?.TunReadBackpressureEligible == true ? sole : null;
        if (ReferenceEquals(next, readPressureOwner)) return;
        readPressureOwner?.CancelTunReadBackpressure();
        readPressureOwner = next;
    }

    internal TunReadBackpressureStats TunReadBackpressureSnapshot()
    {
        lock (gate) return readPressure.Snapshot(readPressureEnabled, readPressureOwner != null);
    }

    internal void CancelPendingTunWait()
    {
        lock (gate)
        {
            tunStopping = true;
            if (tunWait.Active) tunWait.Notify();
            RefreshTunReadBackpressure();
        }
    }

    internal async Task FinishAsync(TunnelConnection current)
    {
        if (Interlocked.Exchange(ref current.Finishing, 1) != 0)
        {
            if (!await current.Ended.Task) throw new IOException("Session persistence failed.");
            return;
        }
        Task? finishTunWait = null;
        lock (gate)
        {
            BeginDisconnect(current);
            if (ReferenceEquals(pendingTunConnection, current))
                finishTunWait = (pendingTunFinished ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
        }
        current.CloseOutbound();
        // 仅在恰好有一包在等此会话时排空它，确保断开摘要包含最终拒收或撤销结果。
        if (finishTunWait != null) await finishTunWait;
        // CancelAsync 已在状态锁内设置取消标志，异步回调结束后才能释放 CTS。
        try { await current.StopCallbacks; } catch (AggregateException) { }
        var info = current.Snapshot();
        RecentDiagnostics.Record(info);
        bool written = false;
        try
        {
            // 先确认资源批次，再将覆盖状态、断开与租约释放在同一事务内结算。
            bool? complete = current.ResourceAudit == null ? null : await resourceAudit!.FinishAsync(current.ResourceAudit);
            for (var attempt = 1; attempt <= 3; attempt++)
            {
                try { recordEnd(info, current.Reason, complete); written = true; break; }
                catch (Exception) when (attempt < 3) { await Task.Delay(100 * attempt); }
            }
        }
        finally
        {
            // 审计/租约落盘失败，停止接入；下次独占启动时对账。
            lock (gate)
            {
                if (!written && storageHealthy)
                {
                    storageHealthy = false;
                    activities?.Event("vpn-storage", "storage.release.failed", 2, ("sessionId", info.Id));
                }
                current.Lifetime.Complete();
                Remove(current);
            }
            current.Stop.Dispose();
            current.Ended.TrySetResult(written);
            if (!written) storageFailure();
            long dropped = Interlocked.Read(ref current.Dropped);
            if (dropped > 0)
                activities?.Event("vpn-tun", "tun.session.drops", 4, ("sessionId", info.Id),
                    ("count", dropped.ToString(CultureInfo.InvariantCulture)));
        }
    }

    private void Remove(TunnelConnection current)
    {
        byId.Remove(current.Info.Id);
        byAddress.Remove(current.Policy.AssignedAddress);
        // 组编辑后旧会话可以继续占用旧池地址，按实际释放的地址判断恢复。
        if (!storageHealthy || exhausted.Count == 0) return;
        foreach (var (cidr, item) in exhausted.Where(x => x.Value.Pool.ContainsAssignable(current.Info.Address) &&
            !x.Value.Reserved.Contains(current.Policy.AssignedAddress)).ToArray())
        {
            exhausted.Remove(cidr);
            activities?.Event("vpn-pool", "pool.recovered", 5, ("groupId", item.GroupId));
        }
    }

    internal TunnelSessionInfo[] Active()
    {
        lock (gate) return online.Select(c => c.Snapshot()).ToArray();
    }

    internal IReadOnlyList<(string Address, GroupInfo Group)> ManagedNetworkOverrides(IReadOnlyDictionary<string, GroupInfo> groups)
    {
        lock (gate)
        {
            // 包含已占地址、尚未答复 CONNECT 的会话；宿主对账不能在握手期间移除它需要的 /32。
            // 比较实际内容，配置恢复可能在同一修订号下还原另一份策略。
            List<(string, GroupInfo)> overrides = [];
            foreach (var c in byAddress.Values)
                if (!groups.TryGetValue(c.Group.Id, out var group) || group.AddressPool != c.Group.AddressPool ||
                    !group.AllowedNetworks.AsSpan().SequenceEqual(c.Group.AllowedNetworks))
                {
                    if (overrides.Count == ManagedNetworkPlan.MaxEntries) throw new ManagedNetworkException("plan-limit");
                    overrides.Add((c.Info.Address, c.Group));
                }
            return overrides;
        }
    }

    internal (TunnelSessionInfo[] Items, int Total) ActivePage(int page, int size)
    {
        lock (gate)
        {
            // 在线顺序和总数来自同一次快照；只复制本页，组增多也不会扩大单次 IPC 响应。
            var items = online.Skip((page - 1) * size).Take(size).Select(c => c.Snapshot()).ToArray();
            return (items, online.Count);
        }
    }

    internal TunnelMapPage? ReadMapPage(string? after, int size)
    {
        lock (gate)
        {
            var node = online.First;
            if (after != null)
            {
                if (!byId.TryGetValue(after, out var previous) || previous.OnlineNode is not { } cursor) return null;
                node = cursor.Next;
            }
            // 使用连接 ID 对应的链表节点继续扫描，且只读取累计量，避免采样加锁影响发送诊断路径。
            var items = new List<TunnelMapCounter>(Math.Min(online.Count, size));
            for (; node != null && items.Count < size; node = node.Next)
            {
                var connection = node.Value;
                var info = connection.Info;
                items.Add(new(info.Id, info.UserId, info.Username, info.GroupName, info.Address, info.RemoteAddress,
                    info.StartedAt, Interlocked.Read(ref connection.Received), Interlocked.Read(ref connection.Sent)));
            }
            return new(mapInstance, onlineGeneration, online.Count, items.ToArray());
        }
    }

    internal Task<bool>? Disconnect(string id, string reason)
    {
        lock (gate)
        {
            if (!byId.TryGetValue(id, out var c)) return null;
            if (c.Lifetime.State == TunnelState.Disconnecting) return c.Ended.Task;
            if (c.Lifetime.State != TunnelState.Online) return null;
            StopOnline(c, "admin: " + reason);
            return c.Ended.Task;
        }
    }

    private void StopOnline(TunnelConnection c, string reason)
    {
        BeginDisconnect(c);
        c.SetReason(reason);
        c.StopCallbacks = c.Stop.CancelAsync();
    }

    internal void CheckAuthorization(Func<IReadOnlyList<(string UserId, string GroupId)>,
        Dictionary<(string UserId, string GroupId), VpnPeerAccess>> read)
    {
        RecentDiagnostics.Prune();
        TunnelConnection[] candidates;
        lock (gate) candidates = online.ToArray();
        if (candidates.Length == 0) return;
        // 沿用五秒维护周期，根据上个窗口的并发使用量归还多余租约，清零操作不占注册表锁。
        foreach (var candidate in candidates) candidate.TrimIdleSendBuffers();

        // SQLite 每次最多复核 128 份成员资格。一次查询失败只撤销无法复核的这批会话。
        bool failed = false;
        foreach (var batch in candidates.GroupBy(c => (c.Info.UserId, c.Group.Id)).Chunk(128))
        {
            Dictionary<(string, string), VpnPeerAccess>? access = null;
            try { access = read(batch.Select(g => g.Key).ToArray()); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { failed = true; }
            lock (gate)
            {
                foreach (var member in batch)
                foreach (var c in member)
                {
                    if (c.Lifetime.State != TunnelState.Online) continue;
                    if (access == null) StopOnline(c, "authorization-store-unavailable");
                    else if (!access.TryGetValue(member.Key, out var current) || current.UserRevision != c.UserRevision)
                        StopOnline(c, "account-access-revoked");
                    else c.PeerAccess = current;
                }
            }
        }
        lock (gate)
        {
            if (failed && !authorizationFailed)
                activities?.Event("vpn-storage", "storage.auth.failed", 3);
            else if (!failed && authorizationFailed)
                activities?.Event("vpn-storage", "storage.auth.recovered", 5);
            authorizationFailed = failed;
        }
    }

    internal void RouteFromClient(TunnelConnection sender, ReadOnlySpan<byte> packet, ITunnelDevice device,
        TunnelForwardTimings? sample = null)
    {
        string? drop = Forward(packet);
        if (drop != null)
        {
            sender.Drop(drop);
            return;
        }
        if (sender.ResourceAudit is { } audit)
        {
            long beforeAudit = sample?.Timestamp() ?? 0;
            audit.Record(packet);
            sample?.Audited(beforeAudit);
        }
        long beforeAccounting = sample?.Timestamp() ?? 0;
        sender.ReceivedData(packet.Length);
        Interlocked.Exchange(ref sender.LastData, Environment.TickCount64);
        sample?.Accounted(beforeAccounting);

        string? Forward(ReadOnlySpan<byte> frame)
        {
            if (!Ipv4Policy.TryReadEndpoints(frame, out uint src, out uint dst) || src != sender.Policy.AssignedAddress)
                return "acl";
            if (frame.Length > sender.Group.Mtu) return "mtu";
            long beforeLock = sample?.Timestamp() ?? 0;
            lock (gate)
            {
                sample?.AcquiredRegistry(beforeLock);
                if (sender.Lifetime.State != TunnelState.Online) return "peer-offline";
                // 先认租约再查资源 ACL。即使 ACL 含 /0，互访拒绝或对端正在断开也不会回落至 TUN。
                if (byAddress.TryGetValue(dst, out var peer))
                {
                    if (peer.Lifetime.State != TunnelState.Online) return "peer-offline";
                    if (!VpnPeerPolicy.Allows(sender.Group.Id, sender.PeerAccess, peer.Group.Id, peer.PeerAccess))
                        return "peer-access";
                    if (frame.Length > peer.Group.Mtu) return "mtu";
                    return QueuePacket(peer, frame);
                }
            }
            if (sender.PeerPolicy.IsClientAddress(dst)) return "peer-offline";
            if (!sender.Policy.AllowsRemote(dst)) return "acl";
            // TryWrite 只写一次完整包，忙或失败同样消耗时间。仅成功转发才进入审计和计量。
            long beforeWrite = sample?.Timestamp() ?? 0;
            try { return device.TryWrite(frame) ? null : "device-busy"; }
            catch (IOException) { sender.DeviceWriteFailed(); throw; }
            finally { sample?.WroteTun(beforeWrite); }
        }
    }

    internal void RouteToClient(ReadOnlySpan<byte> packet)
    {
        var current = TryRouteTunPacket(packet, out uint src, out uint dst);
        if (current == null) return;
        // 所有等待均在注册表锁和会话队列锁之外。单一 TUN 读者尚未读取下一包，原 span 持续有效。
        bool signalled = false;
        try { signalled = tunWait.Wait(); }
        finally { FinishTunPacket(current, src, dst, packet, signalled); }
    }

    // 返回非空时，调用者拥有唯一的待处理原包，需要在 finally 中调用 FinishTunPacket。
    internal TunnelConnection? TryRouteTunPacket(ReadOnlySpan<byte> packet, out uint src, out uint dst)
    {
        var current = TryRouteTunPacket(packet, out src, out dst, out var pause);
        // 当前 DATA 已入队，停读期间不持有会话或注册表锁，也不需要重投原包。
        pause?.Wait();
        return current;
    }

    internal TunnelConnection? TryRouteTunPacket(ReadOnlySpan<byte> packet, out uint src, out uint dst,
        out TunReadBackpressure? pause)
    {
        pause = null;
        if (!Ipv4Policy.TryReadEndpoints(packet, out src, out dst))
        {
            Interlocked.Increment(ref invalidPackets);
            activities?.Repeated("vpn-tun", "tun.packet.dropped", 4, "invalid-ipv4");
            return null;
        }
        TunnelConnection current;
        lock (gate)
        {
            if (!byAddress.TryGetValue(dst, out current!) || current.Lifetime.State != TunnelState.Online)
            {
                // 已下线地址的迟到包只累加本机指标，避免一次正常退出引发远端告警。
                Interlocked.Increment(ref unleasedPackets);
                return null;
            }
            if (RejectTunSource(current, src, packet.Length) is { } rejected)
            {
                current.Drop(rejected);
                return null;
            }
            var candidate = singleTunWaitEnabled && !tunStopping && online.Count == 1 && !tunWait.Active ? tunWait : null;
            var result = current.QueueOutbound(CstpFrameType.Data, packet, true, candidate,
                ReferenceEquals(readPressureOwner, current) ? readPressure : null, out pause);
            if (result == OutboundQueueResult.WaitingForSlot)
            {
                pendingTunConnection = current;
                return current;
            }
            if (DropReason(result) is { } reason) current.Drop(reason);
        }
        return null;
    }

    internal void FinishTunPacket(TunnelConnection current, uint src, uint dst, ReadOnlySpan<byte> packet, bool signalled)
    {
        lock (gate)
        {
            if (!ReferenceEquals(pendingTunConnection, current)) throw new InvalidOperationException("TUN wait owner changed.");
            bool recovered = false, expired = false, aborted = true;
            try
            {
                if (tunStopping || !byAddress.TryGetValue(dst, out var owner) || !ReferenceEquals(owner, current) ||
                    current.Lifetime.State != TunnelState.Online) current.Drop("peer-offline");
                else if (RejectTunSource(current, src, packet.Length) is { } rejected) current.Drop(rejected);
                else
                {
                    // 截止只结束睡眠。此刻若已有空槽，做一次无需等待的入队即可救回原包。
                    var retry = current.QueueOutbound(CstpFrameType.Data, packet);
                    if (DropReason(retry) is { } reason) current.Drop(reason);
                    recovered = retry == OutboundQueueResult.Accepted;
                    aborted = retry == OutboundQueueResult.Closed;
                    expired = !signalled && !aborted;
                }
            }
            finally
            {
                current.CompleteTunQueueWait(recovered, expired, aborted,
                    tunWait.Finish(System.Diagnostics.Stopwatch.GetTimestamp()));
                pendingTunConnection = null;
                pendingTunFinished?.TrySetResult();
                pendingTunFinished = null;
            }
        }
    }

    // 调用方持有注册表锁。等待期间源地址有可能已成为新的客户端租约，必须重新校验。
    private string? RejectTunSource(TunnelConnection current, uint source, int length)
    {
        if (length > current.Group.Mtu) return "mtu";
        if (byAddress.ContainsKey(source) || current.PeerPolicy.IsClientAddress(source)) return "peer-source";
        return current.Policy.AllowsRemote(source) ? null : "acl";
    }

    private static string? QueuePacket(TunnelConnection recipient, ReadOnlySpan<byte> packet) =>
        DropReason(recipient.QueueOutbound(CstpFrameType.Data, packet));

    private static string? DropReason(OutboundQueueResult result) =>
        result switch
        {
            OutboundQueueResult.Accepted => null,
            OutboundQueueResult.Full => "queue-full",
            OutboundQueueResult.BudgetExceeded => "buffer-budget",
            OutboundQueueResult.TooLarge => "mtu",
            _ => "peer-offline"
        };
}
