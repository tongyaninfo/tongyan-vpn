using System.Threading.Channels;
using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Service.impl;

/// <summary>管理页面只排队和读缓存，公网归属地查询在独立后台并发执行。</summary>
internal sealed class IPLocationResolver(TongYanIPLocation adapter) : BackgroundService
{
    private sealed record Work(string Ip, IPLocationSettings Settings);
    private sealed record Cached(IPLocationResult Value, DateTimeOffset Expires, LinkedListNode<string> Node);

    private readonly object gate = new();
    private readonly Channel<Work> queue = Channel.CreateBounded<Work>(1024);
    private readonly HashSet<string> pending = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Cached> cache = new(StringComparer.Ordinal);
    private readonly LinkedList<string> cacheOrder = new();
    private IPLocationSettings? current;
    private CancellationTokenSource generation = new();

    public void Apply(IPLocationSettings settings)
    {
        CancellationTokenSource previous;
        lock (gate)
        {
            if (current != null && current.Revision >= settings.Revision) return;
            current = settings;
            previous = generation;
            generation = new();
            while (queue.Reader.TryRead(out _)) { }
            pending.Clear();
            cache.Clear();
            cacheOrder.Clear();
        }
        previous.Cancel();
        previous.Dispose();
    }

    public IPLocationBatchResult Resolve(IEnumerable<string> inputs, IPLocationSettings settings)
    {
        Apply(settings);
        lock (gate)
        {
            var active = current!;
            var items = new List<IPLocationResult>();
            foreach (string input in inputs.Distinct(StringComparer.Ordinal))
            {
                if (!active.Enabled) { items.Add(new(input, "disabled")); continue; }
                if (IPLocationAddress.Classify(input, out string ip) is { } local) { items.Add(local); continue; }
                if (cache.TryGetValue(ip, out var entry))
                {
                    cacheOrder.Remove(entry.Node);
                    if (entry.Expires > DateTimeOffset.UtcNow)
                    {
                        cacheOrder.AddLast(entry.Node);
                        items.Add(entry.Value with { Ip = input });
                        continue;
                    }
                    cache.Remove(ip);
                }
                if (pending.Contains(ip) || queue.Writer.TryWrite(new(ip, active)))
                {
                    pending.Add(ip);
                    items.Add(new(input, "pending"));
                }
                else items.Add(new(input, "busy"));
            }
            return new(active.Enabled, items);
        }
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.WhenAll(
        Enumerable.Range(0, 4).Select(_ => ConsumeAsync(stoppingToken)));

    private async Task ConsumeAsync(CancellationToken stoppingToken)
    {
        await foreach (var work in queue.Reader.ReadAllAsync(stoppingToken))
        {
            CancellationTokenSource request;
            lock (gate)
            {
                if (current?.Revision != work.Settings.Revision) continue;
                request = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, generation.Token);
            }
            IPLocationResult result;
            using (request)
            {
                try { result = await adapter.ResolveAsync(work.Ip, work.Settings, request.Token); }
                catch (OperationCanceledException) when (request.IsCancellationRequested) { continue; }
                catch (Exception error) when (error is not OutOfMemoryException) { result = new(work.Ip, "failed"); }
            }
            lock (gate)
            {
                // 已切换或关闭的适配器不能把迟到的结果写回当前配置的缓存。
                if (current?.Revision != work.Settings.Revision) continue;
                pending.Remove(work.Ip);
                if (cache.Count >= 10_000 && cacheOrder.First is { } oldest)
                {
                    cache.Remove(oldest.Value);
                    cacheOrder.RemoveFirst();
                }
                var ttl = result.Status == "resolved" ? TimeSpan.FromDays(1) : TimeSpan.FromMinutes(1);
                cache[work.Ip] = new(result, DateTimeOffset.UtcNow + ttl, cacheOrder.AddLast(work.Ip));
            }
        }
    }

    public override void Dispose()
    {
        base.Dispose();
        generation.Dispose();
    }
}
