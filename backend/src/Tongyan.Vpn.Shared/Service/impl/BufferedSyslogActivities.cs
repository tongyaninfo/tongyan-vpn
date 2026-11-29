using System.Threading.Channels;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Shared.Service.impl;

/// <summary>两个进程分别缓冲普通活动；可靠审计仍直接使用业务事务。</summary>
public sealed class BufferedSyslogActivities : IAsyncDisposable
{
    private readonly Channel<SyslogActivity> channel;
    private readonly long[] dropped = new long[8];
    private readonly int normalLimit;
    private readonly Action<SyslogActivity> write;
    private readonly Action<IReadOnlyList<SyslogActivity>>? writeBatch;
    private readonly Action<int, long>? recordDropped;
    private readonly Task worker;
    private int normalQueued;
    private int dropsPending;
    private bool writeFailed;
    private bool countFailed;

    public BufferedSyslogActivities(Action<SyslogActivity> write, Action<int, long>? recordDropped = null,
        int capacity = 2048, Action<IReadOnlyList<SyslogActivity>>? writeBatch = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        this.write = write;
        this.writeBatch = writeBatch;
        this.recordDropped = recordDropped;
        normalLimit = capacity - capacity / 4;
        channel = Channel.CreateBounded<SyslogActivity>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            // TryWrite 在队列满时立即返回 false，且业务线程不会代替消费者执行写盘回调。
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false
        });
        worker = Task.Run(ConsumeAsync);
    }

    // 普通事件不能占满高严重度预留槽。生产者不等待数据库或网络。
    public void Publish(SyslogActivity activity)
    {
        if (activity.Severity is < 0 or > 7) throw new ArgumentOutOfRangeException(nameof(activity));
        bool normal = activity.Severity > 4;
        if (normal && Interlocked.Increment(ref normalQueued) > normalLimit)
        {
            Interlocked.Decrement(ref normalQueued);
            Drop(activity.Severity);
            return;
        }
        if (channel.Writer.TryWrite(activity)) return;
        if (normal) Interlocked.Decrement(ref normalQueued);
        Drop(activity.Severity);
    }

    private void Drop(int severity)
    {
        Interlocked.Increment(ref dropped[severity]);
        Interlocked.Exchange(ref dropsPending, 1);
    }

    private async Task ConsumeAsync()
    {
        var batch = new List<SyslogActivity>(64);
        while (await channel.Reader.WaitToReadAsync())
        {
            // 仅合并已到达的条目，单个紧急事件无需等待凑满一批。
            batch.Clear();
            while (batch.Count < (writeBatch == null ? 1 : 64) && channel.Reader.TryRead(out var activity))
            {
                if (activity.Severity > 4) Interlocked.Decrement(ref normalQueued);
                batch.Add(activity);
            }
            try
            {
                if (writeBatch == null) write(batch[0]);
                else writeBatch(batch);
                if (writeFailed) WriteLocalDiagnostic("vpn-syslog syslog.outbox.recovered severity=5");
                writeFailed = false;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (!writeFailed) WriteLocalDiagnostic("vpn-syslog syslog.outbox.failed severity=3");
                writeFailed = true;
                foreach (var item in batch) Drop(item.Severity);
            }
            FlushDrops();
        }
        FlushDrops();
    }

    private void FlushDrops()
    {
        if (Interlocked.Exchange(ref dropsPending, 0) == 0) return;
        for (int severity = 0; severity < dropped.Length; severity++)
        {
            long count = Interlocked.Exchange(ref dropped[severity], 0);
            if (count == 0) continue;
            try
            {
                if (recordDropped == null)
                    WriteLocalDiagnostic($"vpn-syslog syslog.dropping severity=4 droppedSeverity={severity} count={count}");
                else
                    recordDropped(severity, count);
                countFailed = false;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // 计数入库失败时保留差额，在下一次真实活动到来时重试。
                Interlocked.Add(ref dropped[severity], count);
                Interlocked.Exchange(ref dropsPending, 1);
                if (!countFailed) WriteLocalDiagnostic("vpn-syslog syslog.drop.counters.failed severity=3");
                countFailed = true;
                return;
            }
        }
    }

    // 发送器自身诊断走本机 stderr。关闭或损坏的输出流也不能终止后台消费。
    private static void WriteLocalDiagnostic(string message)
    {
        try { Console.Error.WriteLine(message); }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    public async ValueTask DisposeAsync()
    {
        channel.Writer.TryComplete();
        await worker;
    }
}
