using System.Collections.Concurrent;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsForwardQueueTests
{
    [Fact]
    public async Task FullQueueWaitsWithoutDroppingOrReusingAnOwnedSlot()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var seen = new ConcurrentQueue<byte>();
        var timings = new DtlsReceiveTimings();
        DtlsReceiveTimings.ProcessingSample sample = default;
        for (int i = 0; i < 256; i++) sample = timings.BeginProcessing();
        await using var queue = new DtlsForwardQueue(20, () => 0, (data, _) =>
        {
            entered.Set();
            release.Wait(stop.Token);
            seen.Enqueue(data[0]);
        }, _ => stop.Cancel(), stop.Token);
        byte[] shared = new byte[20];
        try
        {
            for (byte i = 0; i < DtlsForwardQueue.Capacity; i++)
            {
                shared[0] = i;
                Assert.True(queue.Enqueue(shared, 0, sample));
            }
            Assert.True(entered.Wait(TimeSpan.FromSeconds(3)));
            shared[0] = DtlsForwardQueue.Capacity;
            var last = Task.Run(() => queue.Enqueue(shared, 0, sample));
            Assert.True(SpinWait.SpinUntil(() => queue.Snapshot().FullWaits == 1, 3000));
            Assert.False(last.IsCompleted);
            release.Set();
            Assert.True(await last.WaitAsync(stop.Token));
            queue.WaitThroughPublished();
            Assert.Equal(Enumerable.Range(0, DtlsForwardQueue.Capacity + 1).Select(i => (byte)i), seen);
            var detail = queue.Snapshot();
            Assert.Equal(DtlsForwardQueue.Capacity, detail.PeakSlots);
            Assert.Equal(detail.PeakSlots + 1, detail.SampledAdmissions);
            Assert.Equal(detail.SampledAdmissions, detail.SampledDequeues);
            Assert.Equal(0, detail.InvalidatedPackets);
        }
        finally { release.Set(); }
    }

    [Fact]
    public async Task CutoverWaitsForInFlightWriteAndInvalidatesPendingOldGeneration()
    {
        int generation = 0;
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var seen = new ConcurrentQueue<byte>();
        await using var queue = new DtlsForwardQueue(20, () => Volatile.Read(ref generation), (data, _) =>
        {
            entered.Set();
            release.Wait(stop.Token);
            seen.Enqueue(data[0]);
        }, _ => stop.Cancel(), stop.Token);
        try
        {
            Assert.True(queue.Enqueue([1], 0, default));
            Assert.True(entered.Wait(TimeSpan.FromSeconds(3)));
            Assert.True(queue.Enqueue([2], 0, default));
            Interlocked.Increment(ref generation);
            var cutover = Task.Run(queue.WaitThroughPublished);
            Assert.False(cutover.IsCompleted);
            release.Set();
            await cutover.WaitAsync(stop.Token);
            Assert.True(queue.Enqueue([3], 1, default));
            queue.WaitThroughPublished();
            Assert.Equal(new byte[] { 1, 3 }, seen);
            Assert.Equal(1, queue.Snapshot().InvalidatedPackets);
        }
        finally { release.Set(); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancelOrWriteFailureReleasesFullProducerAndBarriers(bool cancel)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var release = new ManualResetEventSlim();
        var failure = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var queue = new DtlsForwardQueue(20, () => 0, (_, _) =>
        {
            if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
            if (!cancel) throw new IOException();
        }, ex => failure.SetResult(ex), stop.Token);
        try
        {
            for (int i = 0; i < DtlsForwardQueue.Capacity; i++) Assert.True(queue.Enqueue([1], 0, default));
            var blocked = Task.Run(() => queue.Enqueue([2], 0, default));
            Assert.True(SpinWait.SpinUntil(() => queue.Snapshot().FullWaits == 1, 3000));
            if (cancel) await stop.CancelAsync();
            release.Set();
            Assert.False(await blocked.WaitAsync(TimeSpan.FromSeconds(3)));
            await Task.Run(queue.WaitThroughPublished).WaitAsync(TimeSpan.FromSeconds(3));
            if (cancel) Assert.False(failure.Task.IsCompleted);
            else Assert.IsType<IOException>(await failure.Task.WaitAsync(TimeSpan.FromSeconds(3)));
        }
        finally { release.Set(); }
    }
}
