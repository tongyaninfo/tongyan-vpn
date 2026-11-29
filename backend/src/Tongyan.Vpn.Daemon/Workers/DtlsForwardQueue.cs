using System.Diagnostics;
using System.Security.Cryptography;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Daemon.Workers;

// 一个已认证的数据通道、一个解密生产者、一个转发工作者。容量包括正在写 TUN 的包。
internal sealed class DtlsForwardQueue : IAsyncDisposable
{
    internal const int Capacity = 16;
    internal delegate void Forward(ReadOnlySpan<byte> payload, DtlsReceiveTimings.ProcessingSample sample);
    private readonly record struct Item(int Size, int Generation, DtlsReceiveTimings.ProcessingSample Sample, long Enqueued);
    private readonly object gate = new();
    private readonly Item[] items = new Item[Capacity];
    private readonly byte[] slots;
    private readonly int mtu;
    private readonly CancellationToken token;
    private readonly Func<int> generation;
    private readonly Forward forward;
    private readonly Action<Exception> failed;
    private readonly Task worker;
    private readonly CancellationTokenRegistration registration;
    private bool closed;
    private long published, finished, fullWaits, invalidated, admissionSamples, admissionTicks, dequeueSamples, delayTicks;
    private int peak, waitingForCompletion;

    internal DtlsForwardQueue(int mtu, Func<int> generation, Forward forward, Action<Exception> failed, CancellationToken token)
    {
        this.mtu = mtu;
        this.generation = generation;
        this.forward = forward;
        this.failed = failed;
        this.token = token;
        slots = new byte[Capacity * mtu];
        registration = token.UnsafeRegister(_ => Close(), null);
        worker = Task.Factory.StartNew(Run, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    internal bool Enqueue(ReadOnlySpan<byte> payload, int epoch, DtlsReceiveTimings.ProcessingSample sample)
    {
        if (payload.Length > mtu) throw new ArgumentOutOfRangeException(nameof(payload));
        long start = sample.Timestamp();
        lock (gate)
        {
            if (!closed && published - finished == Capacity)
            {
                fullWaits++;
                while (!closed && published - finished == Capacity) Monitor.Wait(gate);
            }
            if (closed) return false;
            int slot = (int)(published % Capacity);
            payload.CopyTo(slots.AsSpan(slot * mtu, payload.Length));
            long enqueued = sample.Timestamp();
            items[slot] = new(payload.Length, epoch, sample, enqueued);
            if (enqueued != 0) { admissionSamples++; admissionTicks += enqueued - start; }
            long occupied = ++published - finished;
            if (occupied > peak) peak = (int)occupied;
            if (occupied == 1) Monitor.PulseAll(gate);
            return true;
        }
    }

    // 只等待调用时已经公布的序号。切回 TLS 或内联时，后续代次不会无限延长等待。
    internal void WaitThroughPublished()
    {
        lock (gate)
        {
            long target = published;
            if (finished >= target) return;
            waitingForCompletion++;
            try { while (finished < target) Monitor.Wait(gate); }
            finally { waitingForCompletion--; }
        }
    }

    private void Run()
    {
        try
        {
            while (true)
            {
                int slot;
                Item item;
                lock (gate)
                {
                    while (!closed && finished == published) Monitor.Wait(gate);
                    if (finished == published) return;
                    slot = (int)(finished % Capacity);
                    item = items[slot];
                    if (item.Enqueued != 0) { dequeueSamples++; delayTicks += Stopwatch.GetTimestamp() - item.Enqueued; }
                }
                bool stale = token.IsCancellationRequested || item.Generation != generation();
                if (!stale) forward(slots.AsSpan(slot * mtu, item.Size), item.Sample);
                lock (gate)
                {
                    if (stale) invalidated++;
                    bool wasFull = published - finished == Capacity;
                    finished++;
                    if (wasFull || waitingForCompletion > 0) Monitor.PulseAll(gate);
                }
            }
        }
        catch (Exception ex)
        {
            // 在调用外部故障处理器前释放入队和模式切换等待。失败包不重投到其他通道。
            lock (gate) { closed = true; finished = published; Monitor.PulseAll(gate); }
            failed(ex);
        }
        finally { CryptographicOperations.ZeroMemory(slots); }
    }

    private void Close()
    {
        lock (gate) { closed = true; Monitor.PulseAll(gate); }
    }

    internal DtlsForwardQueueDiagnostics Snapshot()
    {
        const double scale = 1_000_000d;
        lock (gate) return new(Capacity, peak, fullWaits, invalidated, admissionSamples,
            admissionTicks * scale / Stopwatch.Frequency, dequeueSamples, delayTicks * scale / Stopwatch.Frequency);
    }

    public async ValueTask DisposeAsync()
    {
        Close();
        await worker;
        registration.Dispose();
    }
}
