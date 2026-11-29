using System.Runtime.InteropServices;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Service.impl;

internal sealed class TrafficMeter(TimeProvider clock, Action<TrafficBucketWrite> enqueue, Action<string> report)
{
    // 控制实时账号样本的内存。高并发时分片保留历史总量，实时缺口有单独的采样事件。
    private const int MaxUsersPerSlice = 512;
    private struct Bytes { internal long Rx, Tx; }
    private sealed record UserSample(DateTimeOffset At, Dictionary<string, Bytes> Bytes);

    private readonly object gate = new();
    private readonly Queue<LiveTrafficPoint> serverHistory = new();
    private readonly Queue<UserSample> userHistory = new();
    private Dictionary<string, Bytes> secondUsers = new();
    private Dictionary<string, TrafficByteCount> bucketUsers = new();
    private long second = clock.GetUtcNow().ToUnixTimeSeconds();
    private long secondRx, secondTx, bucketRx, bucketTx;
    private int coverage;
    private bool clientsOnline, hadClientThisSecond;
    private bool incompleteUserSample, stopped;

    internal void SetClientsOnline(bool online)
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            Advance(now.ToUnixTimeSeconds());
            // 秒内短连接也有覆盖；最后一条连接恰在整秒断开时只覆盖前一秒。
            hadClientThisSecond |= online || (clientsOnline && now.UtcTicks % TimeSpan.TicksPerSecond != 0);
            clientsOnline = online;
        }
    }

    internal void Record(string userId, int rx, int tx)
    {
        lock (gate)
        {
            Advance(clock.GetUtcNow().ToUnixTimeSeconds());
            if (secondUsers.Count == MaxUsersPerSlice && !secondUsers.ContainsKey(userId))
            {
                // 极端账号轮换时历史桶分片，不漏计字节；缺乏完整明细的实时秒按断点显示。
                MergeIntoBucket();
                secondUsers.Clear();
                if (!incompleteUserSample) report("user-sample-capacity");
                incompleteUserSample = true;
            }
            ref var bytes = ref CollectionsMarshal.GetValueRefOrAddDefault(secondUsers, userId, out _);
            bytes.Rx += rx;
            bytes.Tx += tx;
            secondRx += rx;
            secondTx += tx;
        }
    }

    internal async Task SampleAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            DateTimeOffset now;
            lock (gate)
            {
                now = clock.GetUtcNow();
                Advance(now.ToUnixTimeSeconds());
            }
            // 使用本次采样的时间安排下一次唤醒；剩余不足一毫秒时向上取整，避免早醒后跳过整秒。
            long ticks = TimeSpan.TicksPerSecond - now.UtcTicks % TimeSpan.TicksPerSecond;
            int milliseconds = (int)((ticks + TimeSpan.TicksPerMillisecond - 1) / TimeSpan.TicksPerMillisecond);
            await Task.Delay(TimeSpan.FromMilliseconds(milliseconds), clock, token);
        }
    }

    internal void Tick()
    {
        lock (gate) Advance(clock.GetUtcNow().ToUnixTimeSeconds());
    }

    private void Advance(long now)
    {
        if (now == second) return;
        MergeIntoBucket();
        if (now > second)
        {
            var at = DateTimeOffset.FromUnixTimeSeconds(second);
            serverHistory.Enqueue(new(at, secondRx, secondTx));
            if (!incompleteUserSample) userHistory.Enqueue(new(at, secondUsers));
            if (now - second > 1) report("sampling-gap");
        }
        else
        {
            // 时钟回拨产生一段新的 UTC 时间轴；存储使用唯一片段标识，重叠秒的字节仍可相加。
            serverHistory.Clear();
            userHistory.Clear();
            report("clock-reversed");
        }
        if (now / 10 != second / 10 || now < second) PublishBucket();
        second = now;
        secondUsers = new();
        secondRx = secondTx = 0;
        hadClientThisSecond = false;
        incompleteUserSample = false;
        while (serverHistory.TryPeek(out var head) && head.At.ToUnixTimeSeconds() < now - 300) serverHistory.Dequeue();
        while (userHistory.TryPeek(out var head) && head.At.ToUnixTimeSeconds() < now - 60) userHistory.Dequeue();
    }

    private void MergeIntoBucket()
    {
        // 全离线的秒仅保留实时点。已经成功转发的尾部字节即使在断开后才计数也要落盘。
        if (!clientsOnline && !hadClientThisSecond && secondRx == 0 && secondTx == 0) return;
        int bit = 1 << (int)(second % 10);
        coverage |= bit;
        foreach (var (userId, bytes) in secondUsers)
        {
            if (bucketUsers.Count == MaxUsersPerSlice && !bucketUsers.ContainsKey(userId))
            {
                PublishBucket();
                coverage = bit;
            }
            bucketUsers.TryGetValue(userId, out var previous);
            bucketUsers[userId] = new((previous?.RxBytes ?? 0) + bytes.Rx, (previous?.TxBytes ?? 0) + bytes.Tx);
            bucketRx += bytes.Rx;
            bucketTx += bytes.Tx;
        }
    }

    private void PublishBucket()
    {
        if (coverage == 0) return;
        var start = DateTimeOffset.FromUnixTimeSeconds(second - second % 10);
        enqueue(new(Guid.NewGuid().ToString("N"), start, coverage, bucketRx, bucketTx, bucketUsers));
        coverage = 0;
        bucketRx = bucketTx = 0;
        bucketUsers = new();
    }

    internal LiveTraffic Read(string[]? userIds, DateTimeOffset? after)
    {
        DateTimeOffset? latest;
        UserSample[] samples;
        lock (gate)
        {
            latest = serverHistory.Count == 0 ? null : serverHistory.Last().At;
            if (userIds == null || userIds.Length == 0)
                return new(latest, serverHistory.Where(p => after == null || p.At > after).ToArray(), new());
            samples = userHistory.Where(p => after == null || p.At > after).ToArray();
        }
        // 已结束的秒字典永远不再变化。批量构造一页用户曲线时放开数据包计数锁。
        var series = new Dictionary<string, LiveTrafficPoint[]>(userIds.Length);
        foreach (string userId in userIds)
        {
            series[userId] = Array.ConvertAll(samples, sample =>
            {
                sample.Bytes.TryGetValue(userId, out var bytes);
                return new LiveTrafficPoint(sample.At, bytes.Rx, bytes.Tx);
            });
        }
        return new(latest, [], series);
    }

    internal void Finish()
    {
        lock (gate)
        {
            if (stopped) return;
            stopped = true;
            var now = clock.GetUtcNow();
            Advance(now.ToUnixTimeSeconds());
            // 监听器与所有会话已退出。保存停机的部分秒；恰在边界停止时不产生下一秒的零值。
            if (secondRx != 0 || secondTx != 0 || now.UtcTicks % TimeSpan.TicksPerSecond != 0) MergeIntoBucket();
            PublishBucket();
        }
    }
}
