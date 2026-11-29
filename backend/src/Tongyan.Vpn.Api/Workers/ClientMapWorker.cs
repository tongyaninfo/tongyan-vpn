using Tongyan.Vpn.Api.Models;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Common;

namespace Tongyan.Vpn.Api.Workers;

internal sealed class ClientMapWorker(Func<TunnelIpcRequest, CancellationToken, Task<TunnelIpcResponse>> send,
    TimeProvider clock) : BackgroundService
{
    private const int PageSize = 100;
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxSampleAge = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan DemandLifetime = TimeSpan.FromSeconds(30);
    private sealed record TimedCounter(TunnelMapCounter Counter, long Timestamp);
    private sealed record Capture(Guid InstanceId, DateTimeOffset SampledAt, Dictionary<string, TimedCounter> Counters);

    private readonly object gate = new();
    private long? lastDemand;
    private long? publishedAt;
    private long publication;
    private OverviewClientMap? current;
    private Capture? previous;
    private TaskCompletionSource<OverviewClientMap?> next = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal long Publication => Interlocked.Read(ref publication);

    internal async Task<OverviewClientMap> ReadAsync(CancellationToken cancel)
    {
        Task<OverviewClientMap?> pending;
        lock (gate)
        {
            long now = clock.GetTimestamp();
            lastDemand = now;
            if (publishedAt is { } timestamp && clock.GetElapsedTime(timestamp, now) < MaxSampleAge)
                return current ?? throw Unavailable();
            // 多个页面在首次加载或恢复时等待同一份采样，取消单个请求不会中止公共采样。
            pending = next.Task;
        }
        return await pending.WaitAsync(cancel) ?? throw Unavailable();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, clock);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken)) await RefreshAsync(stoppingToken);
        }
        finally
        {
            lock (gate) next.TrySetCanceled(stoppingToken);
        }
    }

    internal async Task RefreshAsync(CancellationToken cancel)
    {
        lock (gate)
        {
            if (lastDemand is not { } demand || clock.GetElapsedTime(demand) >= DemandLifetime)
            {
                // 总览没有读者时停止 IPC 扫描，并释放在线会话的内存样本。
                current = null;
                previous = null;
                publishedAt = null;
                return;
            }
        }

        var capture = await CollectAsync(cancel);
        var snapshot = capture == null ? null : BuildMap(capture);
        previous = capture;
        lock (gate)
        {
            if ((current == null) != (snapshot == null) || current?.Items.Length > 0 || snapshot?.Items.Length > 0)
                Interlocked.Increment(ref publication);
            current = snapshot;
            publishedAt = clock.GetTimestamp();
            next.TrySetResult(snapshot);
            next = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    private async Task<Capture?> CollectAsync(CancellationToken cancel)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(TimeSpan.FromSeconds(2));
        try
        {
            // 所有页共用时限。期间有会话上下线时从首条重读一次，不发布半份快照。
            return await ReadPagesAsync(deadline.Token) ?? await ReadPagesAsync(deadline.Token);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { return null; }
        catch (StoreFault fault) when (fault.Code == "TUNNEL_UNAVAILABLE") { return null; }
    }

    private async Task<Capture?> ReadPagesAsync(CancellationToken cancel)
    {
        var counters = new Dictionary<string, TimedCounter>(StringComparer.Ordinal);
        TunnelMapPage? first = null;
        string? after = null;
        while (true)
        {
            cancel.ThrowIfCancellationRequested();
            var response = await send(new(Guid.NewGuid().ToString("N"), "sessions.map", SessionId: after,
                PageSize: PageSize), cancel);
            if (response.Code == "SESSION_MAP_CHANGED") return null;
            if (!response.Success || response.MapPage is not { Items: { } items } page || page.InstanceId == Guid.Empty ||
                page.Total < 0 || items.Length > PageSize) throw Unavailable();
            first ??= page;
            if (page.InstanceId != first.InstanceId || page.Generation != first.Generation || page.Total != first.Total)
                return null;

            long timestamp = clock.GetTimestamp();
            foreach (var counter in items)
                if (counter == null || string.IsNullOrEmpty(counter.Id) ||
                    !counters.TryAdd(counter.Id, new(counter, timestamp))) throw Unavailable();
            if (counters.Count == page.Total) return new(page.InstanceId, clock.GetUtcNow(), counters);
            if (counters.Count > page.Total || items.Length != PageSize) throw Unavailable();
            after = items[^1].Id;
        }
    }

    private OverviewClientMap BuildMap(Capture capture)
    {
        var baseline = previous?.InstanceId == capture.InstanceId ? previous.Counters : null;
        var items = capture.Counters.Values.Select(sample =>
        {
            var row = sample.Counter;
            double? upload = null, download = null;
            if (baseline != null && baseline.TryGetValue(row.Id, out var before) && before.Counter.StartedAt == row.StartedAt)
            {
                var elapsed = clock.GetElapsedTime(before.Timestamp, sample.Timestamp);
                if (elapsed > TimeSpan.Zero && elapsed <= MaxSampleAge)
                {
                    // 计数方向以服务端为准，服务端接收对应客户端上行。低频采样复用包处理已有原子计数。
                    upload = BitsPerSecond(row.BytesReceived, before.Counter.BytesReceived, elapsed.TotalSeconds);
                    download = BitsPerSecond(row.BytesSent, before.Counter.BytesSent, elapsed.TotalSeconds);
                }
            }
            return new OverviewClientMapItem(row.Id, row.Username, row.RemoteAddress, row.UserId, row.GroupName,
                row.Address, row.StartedAt, upload, download);
        }).ToArray();
        return new(capture.SampledAt, items);
    }

    private static double? BitsPerSecond(long value, long baseline, double seconds) =>
        baseline >= 0 && value >= baseline ? (value - baseline) * 8d / seconds : null;

    private static StoreFault Unavailable() => new(503, "TUNNEL_UNAVAILABLE", "暂时无法读取在线会话地图。");
}
