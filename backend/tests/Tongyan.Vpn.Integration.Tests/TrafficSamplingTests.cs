using System.Collections.Concurrent;
using System.Threading.Channels;
using Tongyan.Vpn.Daemon.Models;
using Tongyan.Vpn.Daemon.Service.impl;
using Tongyan.Vpn.Daemon.Workers;
using Tongyan.Vpn.Shared.Models;
using Tongyan.Vpn.Storage.Service.impl;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed partial class MemoryTunnelTests
{
    private static readonly DateTimeOffset SampleStart = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);

    // 由用例唤醒每个一次性定时器，分别控制唤醒后的首个读数和随后读数。
    private sealed class BoundaryClock : TimeProvider
    {
        internal DateTimeOffset Current = SampleStart;
        internal DateTimeOffset? FirstRead;
        internal readonly Channel<(TimeSpan Delay, Action Fire)> Timers = Channel.CreateUnbounded<(TimeSpan, Action)>();

        public override DateTimeOffset GetUtcNow()
        {
            var now = FirstRead ?? Current;
            FirstRead = null;
            return now;
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var handle = new Timer(callback, state, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            Timers.Writer.TryWrite((dueTime, () => callback(state)));
            return handle;
        }
    }

    [Fact]
    public async Task SamplingAcrossUtcBoundariesKeepsEveryObservedSecondAndLeavesRealGaps()
    {
        var clock = new BoundaryClock();
        var events = new List<string>();
        var buckets = new List<TrafficBucketWrite>();
        var meter = new TrafficMeter(clock, buckets.Add, events.Add);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var sampling = meter.SampleAsync(stop.Token);
        try
        {
            var timer = await clock.Timers.Reader.ReadAsync(stop.Token);
            for (int second = 1; second <= 10; second++)
            {
                var boundary = SampleStart.AddSeconds(second);
                // 首次唤醒比 UTC 秒边界早一个 tick，再读时刚过界。此时仍应安排 1ms 的尾部等待。
                clock.FirstRead = boundary.AddTicks(-1);
                clock.Current = boundary.AddTicks(1);
                timer.Fire();
                var tail = await clock.Timers.Reader.ReadAsync(stop.Token);
                Assert.Equal(TimeSpan.FromMilliseconds(1), tail.Delay);
                tail.Fire();
                timer = await clock.Timers.Reader.ReadAsync(stop.Token);
            }
            Assert.Empty(events);
            Assert.Empty(buckets);
            Assert.Equal(Enumerable.Range(0, 10).Select(n => SampleStart.AddSeconds(n)),
                meter.Read(null, null).Server.Select(point => point.At));

            // 此次确实跨过两个完整秒都没有观察，11、12 秒应留空。
            clock.Current = SampleStart.AddSeconds(13);
            timer.Fire();
            timer = await clock.Timers.Reader.ReadAsync(stop.Token);
            clock.Current = SampleStart.AddSeconds(14);
            timer.Fire();
            await clock.Timers.Reader.ReadAsync(stop.Token);
            Assert.Equal(["sampling-gap"], events);
            Assert.Equal([SampleStart.AddSeconds(10), SampleStart.AddSeconds(13)],
                meter.Read(null, SampleStart.AddSeconds(9)).Server.Select(point => point.At));
        }
        finally
        {
            stop.Cancel();
            try { await sampling; } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
    }

    [Fact]
    public async Task OnlyConfirmedClientsKeepIdleTrafficBuckets()
    {
        var clock = new FakeClock { Current = SampleStart };
        var buckets = new List<TrafficBucketWrite>();
        var meter = new TrafficMeter(clock, buckets.Add, reason => Assert.Fail(reason));
        long sessionId = 0;
        var registry = new TunnelRegistry(() => ++sessionId, (_, _, _) => { }, (_, _) => { }, () => { }, traffic: meter);
        int nextSecond = 1;
        void TickThrough(int seconds)
        {
            while (nextSecond <= seconds)
            {
                clock.Current = SampleStart.AddSeconds(nextSecond++);
                meter.Tick();
            }
        }

        var first = Assert.IsType<TunnelConnection>(registry.Start(User, "local", out _, waitForConnect: true));
        TickThrough(10);
        Assert.Empty(buckets);

        registry.ConfirmConnected(first);
        var second = Assert.IsType<TunnelConnection>(registry.Start(User, "local", out _));
        TickThrough(12);
        await registry.FinishAsync(first);
        TickThrough(20);
        var idle = Assert.Single(buckets);
        Assert.Equal((SampleStart.AddSeconds(10), 1023, 0L, 0L),
            (idle.BucketStartUtc, idle.CoverageMask, idle.RxBytes, idle.TxBytes));

        await registry.FinishAsync(second);
        TickThrough(23);
        // 秒内完成的无流量短连接也确实在线过；整秒边界下线的上一个客户端不占这一桶的首秒。
        clock.Current = SampleStart.AddSeconds(23).AddMilliseconds(200);
        var brief = Assert.IsType<TunnelConnection>(registry.Start(User, "local", out _));
        clock.Current = clock.Current.AddMilliseconds(300);
        await registry.FinishAsync(brief);
        TickThrough(50);
        clock.Current = clock.Current.AddMilliseconds(500);
        meter.Finish();
        Assert.Equal(2, buckets.Count);
        var partial = buckets[1];
        Assert.Equal((SampleStart.AddSeconds(20), 1 << 3, 0L, 0L),
            (partial.BucketStartUtc, partial.CoverageMask, partial.RxBytes, partial.TxBytes));
    }

    [Fact]
    public async Task TrafficIncludesShortConcurrentSessionsAndObservesOnlyFinishedSeconds()
    {
        var clock = new FakeClock { Current = SampleStart };
        var buckets = new List<TrafficBucketWrite>();
        var meter = new TrafficMeter(clock, buckets.Add, reason => Assert.Fail(reason));
        long sessionId = 0;
        var registry = new TunnelRegistry(() => ++sessionId, (_, _, _) => { }, (_, _) => { }, () => { }, traffic: meter);
        var first = Assert.IsType<TunnelConnection>(registry.Start(User, "local", out _));
        var second = Assert.IsType<TunnelConnection>(registry.Start(User, "local", out _));
        first.ReceivedData(100);
        second.SentData(300);
        second.ReceivedData(60);
        await Task.WhenAll(registry.FinishAsync(first), registry.FinishAsync(second));
        var ipc = new IpcEndpoint(registry, traffic: meter);
        var request = new TunnelIpcRequest("request", "traffic", UserIds: [User.UserId, "77"]);
        Assert.Null((await ipc.ExecuteAsync(request, default)).Traffic!.Latest);
        for (int n = 1; n <= 10; n++)
        {
            clock.Current = SampleStart.AddSeconds(n);
            meter.Tick();
        }
        var bucket = Assert.Single(buckets);
        Assert.Equal((SampleStart, 1, 160L, 300L), (bucket.BucketStartUtc, bucket.CoverageMask, bucket.RxBytes, bucket.TxBytes));
        Assert.Equal(new TrafficByteCount(160, 300), bucket.Users[User.UserId]);
        var snapshot = (await ipc.ExecuteAsync(request, default)).Traffic!;
        Assert.Empty(snapshot.Server);
        Assert.Equal(new LiveTrafficPoint(SampleStart, 160, 300), snapshot.Users[User.UserId][0]);
        Assert.All(snapshot.Users["77"], item => Assert.Equal((0L, 0L), (item.RxBytes, item.TxBytes)));
        Assert.Equal(SampleStart.AddSeconds(9), snapshot.Latest);
        var update = (await ipc.ExecuteAsync(request with { After = SampleStart.AddSeconds(8) }, default)).Traffic!;
        Assert.Single(update.Users[User.UserId]);
        Assert.Empty((await ipc.ExecuteAsync(request with { After = update.Latest }, default)).Traffic!.Users["77"]);
        foreach (string[] ids in new string[][] { ["0"], ["+1"], [""], ["1", "1"], Enumerable.Repeat("1", 101).ToArray() })
            Assert.Equal("INVALID_REQUEST", (await ipc.ExecuteAsync(request with { UserIds = ids }, default)).Code);
        meter.Record("77", 1, 2);
        meter.Finish();
        meter.Finish();
        Assert.Equal(2, buckets.Count);
        Assert.Equal((1, 1L, 2L), (buckets[1].CoverageMask, buckets[1].RxBytes, buckets[1].TxBytes));
    }

    [Fact]
    public void TrafficKeepsBoundedWindowsAndSkipsMissingSeconds()
    {
        var clock = new FakeClock { Current = SampleStart };
        var events = new List<string>();
        var meter = new TrafficMeter(clock, _ => { }, events.Add);
        for (int n = 1; n <= 320; n++) { clock.Current = SampleStart.AddSeconds(n); meter.Tick(); }
        Assert.Equal(300, meter.Read(null, null).Server.Length);
        Assert.Equal(60, meter.Read(["1"], null).Users["1"].Length);
        clock.Current = clock.Current.AddSeconds(8);
        meter.Tick();
        Assert.Equal(SampleStart.AddSeconds(320), meter.Read(null, null).Latest);
        Assert.Contains("sampling-gap", events);
        clock.Current = clock.Current.AddSeconds(1);
        meter.Tick();
        Assert.Equal([SampleStart.AddSeconds(328)], meter.Read(null, SampleStart.AddSeconds(320)).Server.Select(p => p.At));
        clock.Current = clock.Current.AddMinutes(-1);
        meter.Tick();
        Assert.Contains("clock-reversed", events);
        Assert.Null(meter.Read(null, null).Latest);
    }

    [Fact]
    public void ExceptionalUserChurnSplitsDurableBucketsWithoutFabricatingUserSamples()
    {
        var clock = new FakeClock { Current = SampleStart };
        var buckets = new List<TrafficBucketWrite>();
        var events = new List<string>();
        var meter = new TrafficMeter(clock, buckets.Add, events.Add);
        for (int i = 1; i <= 520; i++) meter.Record(i.ToString(), i, 1);
        meter.Record("1", 0, 2);
        clock.Current = clock.Current.AddSeconds(1);
        meter.Tick();
        long rx = 520 * 521 / 2;
        Assert.Equal(new LiveTrafficPoint(SampleStart, rx, 522), Assert.Single(meter.Read(null, null).Server));
        Assert.Empty(meter.Read(["1"], null).Users["1"]);
        Assert.Contains("user-sample-capacity", events);
        meter.Finish();
        Assert.Equal(rx, buckets.Sum(batch => batch.RxBytes));
        Assert.Equal(522, buckets.Sum(batch => batch.TxBytes));
        Assert.Equal(3, buckets.Sum(batch => batch.Users.GetValueOrDefault("1")?.TxBytes ?? 0));
        Assert.Equal(buckets.Count, buckets.Select(batch => batch.BatchId).Distinct().Count());
    }

    [Fact]
    public async Task SameSecondRestartAndLostWriteAcknowledgmentPreserveDurableTotals()
    {
        string path = Directory.CreateTempSubdirectory("vpn-traffic-history-").FullName;
        var store = new VpnStore(path);
        store.Migrate();
        var events = new ConcurrentQueue<string>();
        var clock = new FakeClock { Current = SampleStart.AddMilliseconds(200) };
        int calls = 0;
        await using (var first = new TrafficBucketWriter(bucket =>
        {
            store.WriteTrafficBucket(bucket);
            if (Interlocked.Increment(ref calls) == 1) throw new IOException("simulated lost acknowledgment");
        }, events.Enqueue, retry: TimeSpan.FromMilliseconds(1)))
        {
            var meter = new TrafficMeter(clock, first.Enqueue, events.Enqueue);
            meter.Record("31", 40, 60);
            clock.Current = SampleStart.AddMilliseconds(800);
            meter.Finish();
        }
        clock.Current = SampleStart.AddMilliseconds(900);
        var restarted = new VpnStore(path);
        await using (var next = new TrafficBucketWriter(restarted.WriteTrafficBucket, events.Enqueue))
        {
            var meter = new TrafficMeter(clock, next.Enqueue, events.Enqueue);
            meter.Record("31", 10, 20);
            clock.Current = SampleStart.AddSeconds(1);
            meter.Finish();
        }
        foreach (var scope in new string?[] { null, "31" })
        {
            var result = restarted.QueryTraffic(SampleStart, SampleStart.AddSeconds(10), scope);
            Assert.Equal((50L, 80L), (result.RxBytes, result.TxBytes));
            Assert.Equal(1, Assert.Single(result.Points).CoveredSeconds);
        }
        Assert.Contains("write-recovered", events);
    }

    [Fact]
    public async Task WriterRetriesSameBatchReportsOverloadAndDrainsOnStop()
    {
        var events = new ConcurrentQueue<string>();
        var ids = new ConcurrentQueue<string>();
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        int attempts = 0;
        var bucket = new TrafficBucketWrite("first", SampleStart, 1, 0, 0, new Dictionary<string, TrafficByteCount>());
        var writer = new TrafficBucketWriter(item =>
        {
            ids.Enqueue(item.BatchId);
            if (Interlocked.Increment(ref attempts) != 1) return;
            entered.Set();
            if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
            throw new IOException("synthetic transient failure");
        }, events.Enqueue, capacity: 1, retry: TimeSpan.FromMilliseconds(1));
        try
        {
            writer.Enqueue(bucket);
            Assert.True(entered.Wait(TimeSpan.FromSeconds(5)));
            writer.Enqueue(bucket with { BatchId = "second" });
            writer.Enqueue(bucket with { BatchId = "third" });
        }
        finally { release.Set(); await writer.DisposeAsync(); }
        Assert.Equal(["first", "first", "second"], ids);
        Assert.Contains("queue-full", events);
        Assert.Contains("write-failed", events);
        Assert.Contains("write-recovered", events);
        var status = writer.Status();
        Assert.Equal((0, 1L, 1L), (status.PendingBatches, status.WriteFailures, status.DroppedBatches));
        Assert.NotNull(status.LastSuccessUtc);
    }
}
