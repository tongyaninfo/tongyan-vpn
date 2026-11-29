using System.Collections.Concurrent;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Data.Sqlite;
using Tongyan.Vpn.Api.Service.impl;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;
using Tongyan.Vpn.Storage.Service.impl;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class AdminRealtimeWorker(VpnStore store, IHubContext<AdminRealtimeHub> hub, ClientMapWorker map) : BackgroundService
{
    private sealed record Subscriber(string SessionDigest, Action Abort);
    private readonly ConcurrentDictionary<string, Subscriber> connections = new();
    private readonly TunnelClient daemon = new(store.DataDirectory);
    internal int ConnectionCount => connections.Count;

    internal void Connected(string id, string digest, Action abort) => connections[id] = new(digest, abort);
    internal void Disconnected(string id) => connections.TryRemove(id, out _);

    internal sealed record Snapshot(long Version, bool TrafficAvailable, DateTimeOffset? Latest,
        int? Online, SessionAuditPersistenceStatus? Audit, long MapPublication = 0)
    {
        internal string[] ChangesSince(Snapshot? before)
        {
            if (before == null) return ["overview", "sessions", "traffic", "sessionAudit"];
            bool stored = Version != before.Version;
            bool membership = Online != before.Online;
            bool sample = TrafficAvailable != before.TrafficAvailable || Latest != before.Latest;
            List<string> topics = [];
            if (stored || membership) topics.Add("overview");
            // 任何一页的字节数都可能变化，同一秒内同数目换接也由租约提交唤醒。
            if (stored || membership || Online > 0 && sample || MapPublication != before.MapPublication) topics.Add("sessions");
            if (sample) topics.Add("traffic");
            if (stored || Audit != before.Audit) topics.Add("sessionAudit");
            return topics.ToArray();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        VpnStore.ChangeMonitor? reader = null;
        Snapshot? previous = null;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (connections.IsEmpty)
                {
                    reader?.Dispose();
                    reader = null;
                    previous = null;
                    continue;
                }
                try
                {
                    reader ??= store.OpenChangeMonitor();
                    var current = await ReadSnapshot(reader, previous?.Latest, stoppingToken);
                    var topics = current.ChangesSince(previous);
                    // 先完成可能超时的 IPC 采样，再复核订阅者。退出、降权或过期的连接从下次推送移除。
                    var authorized = AuthorizedConnections(reader);
                    if (topics.Length != 0 && authorized.Count != 0)
                        await hub.Clients.Clients(authorized).SendCoreAsync("refresh", [topics], stoppingToken);
                    previous = current;
                }
                catch (Exception error) when (error is SqliteException or IOException or UnauthorizedAccessException)
                {
                    // 无法确认登录状态时关闭长连接。浏览器重连后从原查询接口取得当前快照。
                    foreach (var (id, subscriber) in connections)
                        if (connections.TryRemove(id, out _)) subscriber.Abort();
                    reader?.Dispose();
                    reader = null;
                    previous = null;
                }
            }
        }
        finally { reader?.Dispose(); }
    }

    private List<string> AuthorizedConnections(VpnStore.ChangeMonitor reader)
    {
        List<string> authorized = [];
        foreach (var session in connections.ToArray().GroupBy(c => c.Value.SessionDigest))
        {
            bool active = reader.IsAdminSessionActive(session.Key);
            foreach (var (id, subscriber) in session)
            {
                if (active) authorized.Add(id);
                else if (connections.TryRemove(id, out _)) subscriber.Abort();
            }
        }
        return authorized;
    }

    private async Task<Snapshot> ReadSnapshot(VpnStore.ChangeMonitor reader, DateTimeOffset? after, CancellationToken cancel)
    {
        // 全体浏览器共享三次有界 IPC 读取；只广播失效主题，明细仍从管理员当前筛选的接口读取。
        var trafficTask = ReadDaemon(new(Guid.NewGuid().ToString("N"), "traffic",
            After: after ?? DateTimeOffset.UtcNow.AddSeconds(-2)), cancel);
        var sessionsTask = ReadDaemon(new(Guid.NewGuid().ToString("N"), "sessions", Page: 1, PageSize: 1), cancel);
        var auditTask = ReadDaemon(new(Guid.NewGuid().ToString("N"), "audit.resources.status"), cancel);
        await Task.WhenAll(trafficTask, sessionsTask, auditTask);
        var traffic = (await trafficTask)?.Traffic;
        var sessions = await sessionsTask;
        return new(reader.Version, traffic != null, traffic?.Latest, sessions?.SessionsTotal ?? sessions?.Sessions?.Length,
            (await auditTask)?.ResourceAudit, map.Publication);
    }

    private async Task<TunnelIpcResponse?> ReadDaemon(TunnelIpcRequest request, CancellationToken token)
    {
        try
        {
            var response = await daemon.Send(request, token);
            return response.Success ? response : null;
        }
        catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE") { return null; }
    }
}
