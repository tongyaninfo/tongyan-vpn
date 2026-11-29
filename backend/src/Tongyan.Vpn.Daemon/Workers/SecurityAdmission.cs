using System.Net;
using System.Threading.Channels;
using Tongyan.Vpn.Shared.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// 公网连接只读已应用快照并尝试入队。事件窗口、去重、封禁与解封边界由 SQLite 事务决定。
internal sealed class SecurityAdmission : IAsyncDisposable
{
    private const int BatchSize = 32;
    private readonly Channel<SecurityEventInput> queue;
    private readonly CancellationTokenSource stop = new();
    private readonly Lock refreshGate = new();
    private readonly TimeProvider clock;
    private readonly Func<SecurityState> readState;
    private readonly Func<(int RuleRevision, long BanGeneration)> readVersion;
    private readonly Func<IReadOnlyList<SecurityEventInput>, DateTimeOffset, bool> write;
    private readonly Func<string> newId;
    private readonly Action<string> report;
    private readonly TimeSpan retryDelay;
    private readonly int capacity;
    private readonly Task worker;
    private SecurityState applied;
    private int pending;
    private long writeFailures, dropped, lastSuccessUtcTicks;
    private long lastUnknownDatagram = long.MinValue;

    internal SecurityAdmission(TimeProvider clock, Func<SecurityState> readState,
        Func<(int RuleRevision, long BanGeneration)> readVersion,
        Func<IReadOnlyList<SecurityEventInput>, DateTimeOffset, bool> write,
        Func<string> newId, Action<string> report, int capacity = 1024, TimeSpan? retryDelay = null)
    {
        this.clock = clock;
        this.readState = readState;
        this.readVersion = readVersion;
        this.write = write;
        this.newId = newId;
        this.report = report;
        this.capacity = capacity;
        this.retryDelay = retryDelay ?? TimeSpan.FromMilliseconds(200);
        // 首次对账失败会中止入口启动，避免数据库中仍有效的封禁在重启后失效。
        applied = readState();
        queue = Channel.CreateBounded<SecurityEventInput>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });
        worker = Task.Run(WriteAsync);
    }

    internal bool IsBlocked(string source) => Volatile.Read(ref applied).ActiveBans.ContainsKey(source);

    internal void Record(string source, string entry, string reason, string? target = null)
    {
        var snapshot = Volatile.Read(ref applied);
        var at = clock.GetUtcNow();
        if (Interlocked.Increment(ref pending) > capacity)
        {
            Drop(1, "queue-full");
            return;
        }

        string id;
        try { id = newId(); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Drop(1, "event-id-unavailable");
            return;
        }
        var ip = SecurityIpAddress.TryNormalize(source, out var normalized) ? normalized : null;
        string? generation = null;
        if (ip != null) snapshot.ReleaseGenerations.TryGetValue(ip, out generation);
        var securityEvent = new SecurityEvent(id, at, ip, entry, reason, target,
            ip != null && SecurityReasons.IsCountable(reason));
        if (!queue.Writer.TryWrite(new(securityEvent, snapshot.Rule.Revision, generation)))
            Drop(1, "queue-closed");
    }

    internal void ObserveUnknownDatagram(IPAddress source)
    {
        // 试验 UDP 首包来源可能伪造，只采样观察。全监听限频，避免伪造地址填满队列。
        long now = clock.GetTimestamp();
        long previous = Interlocked.Read(ref lastUnknownDatagram);
        if (previous != long.MinValue && clock.GetElapsedTime(previous, now) < TimeSpan.FromSeconds(10)) return;
        if (Interlocked.CompareExchange(ref lastUnknownDatagram, now, previous) == previous)
            Record(SecurityIpAddress.Normalize(source), "dtls", SecurityReasons.DtlsUnverifiedDatagram);
    }

    internal SecurityAdmissionStatus Status()
    {
        var snapshot = Volatile.Read(ref applied);
        long ticks = Interlocked.Read(ref lastSuccessUtcTicks);
        return new(snapshot.Rule.Revision, snapshot.BanGeneration, Volatile.Read(ref pending),
            Interlocked.Read(ref writeFailures), Interlocked.Read(ref dropped),
            ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero));
    }

    internal async Task ObserveStateAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (await timer.WaitForNextTickAsync(token)) Refresh();
    }

    internal void Refresh()
    {
        // 写线程提交新封禁后立即同步。定时对账捕获管理面改规则或解封，以及提交回执不明确的写入。
        lock (refreshGate)
        {
            try
            {
                if (readVersion() != (applied.Rule.Revision, applied.BanGeneration))
                    Volatile.Write(ref applied, readState());
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // 暂时保留已应用状态，由下次对账继续恢复，页面可通过修订差异识别待生效。
                report("state-read-failed");
            }
        }
    }

    private async Task WriteAsync()
    {
        var batch = new List<SecurityEventInput>(BatchSize);
        try { await DrainAsync(batch); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // 只结算真正入队的事件，关停时正在尝试入队的生产者自行结算。
            int remaining = batch.Count;
            while (queue.Reader.TryRead(out _)) remaining++;
            if (remaining != 0) Drop(remaining, "shutdown-undrained");
        }
    }

    private async Task DrainAsync(List<SecurityEventInput> batch)
    {
        while (await queue.Reader.WaitToReadAsync(stop.Token))
        {
            stop.Token.ThrowIfCancellationRequested();
            while (batch.Count < BatchSize && queue.Reader.TryRead(out var securityEvent)) batch.Add(securityEvent);
            for (int attempt = 0; ; attempt++)
            {
                stop.Token.ThrowIfCancellationRequested();
                bool banChanged;
                try { banChanged = write(batch, clock.GetUtcNow()); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    Interlocked.Increment(ref writeFailures);
                    report("write-failed");
                    if (attempt == 2)
                    {
                        // 提交回执可能丢失。三次确认失败后释放队列容量，由对账恢复已提交的封禁。
                        Drop(batch.Count, "write-unconfirmed");
                        break;
                    }
                    await Task.Delay(retryDelay, stop.Token);
                    continue;
                }

                Interlocked.Exchange(ref lastSuccessUtcTicks, clock.GetUtcNow().UtcTicks);
                if (banChanged || attempt > 0) Refresh();
                Interlocked.Add(ref pending, -batch.Count);
                break;
            }
            batch.Clear();
        }
    }

    private void Drop(int count, string reason)
    {
        Interlocked.Add(ref pending, -count);
        Interlocked.Add(ref dropped, count);
        report(reason);
    }

    public async ValueTask DisposeAsync()
    {
        queue.Writer.TryComplete();
        stop.CancelAfter(TimeSpan.FromSeconds(8));
        try { await worker; }
        finally { stop.Dispose(); }
    }
}
