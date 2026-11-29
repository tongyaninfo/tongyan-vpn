using System.Threading.Channels;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

internal sealed class TrafficBucketWriter : IAsyncDisposable
{
    private readonly Channel<TrafficBucketWrite> queue;
    private readonly CancellationTokenSource stop = new();
    private readonly Action<TrafficBucketWrite> write;
    private readonly Action<string> report;
    private readonly TimeSpan retry;
    private readonly Task worker;
    private int pending;
    private long failures, dropped, lastSuccessUtcTicks;

    internal TrafficBucketWriter(Action<TrafficBucketWrite> write, Action<string> report, int capacity = 60, TimeSpan? retry = null)
    {
        this.write = write;
        this.report = report;
        this.retry = retry ?? TimeSpan.FromSeconds(1);
        // SQLite 忙时保留等待队列，常态容量相当于 10 分钟；数据包路径不会等待磁盘。
        queue = Channel.CreateBounded<TrafficBucketWrite>(new BoundedChannelOptions(capacity)
            { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
        worker = Task.Run(RunAsync);
    }

    internal void Enqueue(TrafficBucketWrite batch)
    {
        Interlocked.Increment(ref pending);
        if (queue.Writer.TryWrite(batch)) return;
        Interlocked.Decrement(ref pending);
        Interlocked.Increment(ref dropped);
        report("queue-full");
    }

    internal TrafficPersistenceStatus Status()
    {
        long ticks = Interlocked.Read(ref lastSuccessUtcTicks);
        return new(Volatile.Read(ref pending), Interlocked.Read(ref failures), Interlocked.Read(ref dropped),
            ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero));
    }

    private async Task RunAsync()
    {
        bool failed = false;
        await foreach (var batch in queue.Reader.ReadAllAsync(stop.Token))
        {
            while (true)
            {
                stop.Token.ThrowIfCancellationRequested();
                try
                {
                    // 如果数据库已提交、调用方未收到结果，始终以同一片段标识重试。
                    write(batch);
                    Interlocked.Exchange(ref lastSuccessUtcTicks, DateTimeOffset.UtcNow.UtcTicks);
                    Interlocked.Decrement(ref pending);
                    if (failed) report("write-recovered");
                    failed = false;
                    break;
                }
                catch (Exception error) when (error is not OutOfMemoryException)
                {
                    failed = true;
                    Interlocked.Increment(ref failures);
                    report("write-failed");
                    await Task.Delay(retry, stop.Token);
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        queue.Writer.TryComplete();
        stop.CancelAfter(TimeSpan.FromSeconds(12));
        try { await worker; }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            int remaining = Interlocked.Exchange(ref pending, 0);
            Interlocked.Add(ref dropped, remaining);
            if (remaining != 0) report("shutdown-undrained");
        }
        finally { stop.Dispose(); }
    }
}
