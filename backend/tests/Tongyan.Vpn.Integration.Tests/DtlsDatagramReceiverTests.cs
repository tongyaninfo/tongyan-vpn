using System.Threading.Channels;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsDatagramReceiverTests
{
    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(2048, true)]
    [InlineData(2049, false)]
    public void ReceiveLengthIncludesOneByteToDetectTruncation(int length, bool valid)
        => Assert.Equal(valid, DtlsTrialChannel.IsValidWireLength(length));

    [Fact]
    public async Task DeliversWithoutWaitingForABatchAndPreservesLengthsAcrossRingWrap()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var input = Channel.CreateBounded<byte[]>(1);
        var output = Channel.CreateBounded<byte[]>(1);
        var receiver = new DtlsDatagramReceiver();
        var run = receiver.RunAsync(new byte[64], Receive, () => 0, (bytes, _) => output.Writer.TryWrite(bytes.ToArray()), timeout.Token);
        try
        {
            for (int i = 0; i < DtlsDatagramReceiver.Capacity * 3; i++)
            {
                var packet = Enumerable.Repeat((byte)i, 1 + i % 61).ToArray();
                await input.Writer.WriteAsync(packet, timeout.Token);
                Assert.Equal(packet, await output.Reader.ReadAsync(timeout.Token));
            }
            Assert.Equal(0, receiver.FullDrops);
        }
        finally { await timeout.CancelAsync(); await run; }

        async ValueTask<int> Receive(Memory<byte> buffer, CancellationToken token)
        {
            var bytes = await input.Reader.ReadAsync(token);
            bytes.CopyTo(buffer);
            return bytes.Length;
        }
    }

    [Fact]
    public async Task HoldsTheInFlightSlotAndDropsOnlyNewDatagramsUnderPressure()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var allowFirst = new ManualResetEventSlim();
        var firstStarted = Signal();
        var burstFinished = Signal();
        var allowLast = Signal();
        var lastKept = Signal();
        var received = new List<int>();
        var epochs = new List<int>();
        var receiver = new DtlsDatagramReceiver();
        int reads = 0, epoch = 1;
        const int last = DtlsDatagramReceiver.Capacity + 9;
        var run = receiver.RunAsync(new byte[16], Receive, () => Volatile.Read(ref epoch), Consume, timeout.Token);
        try
        {
            await burstFinished.Task.WaitAsync(timeout.Token);
            Assert.Equal(8, receiver.FullDrops);
            Assert.Equal(DtlsDatagramReceiver.Capacity, receiver.PeakSlots);
            Volatile.Write(ref epoch, 2);
            allowFirst.Set();
            await lastKept.Task.WaitAsync(timeout.Token);
            allowLast.SetResult();
            await run.WaitAsync(timeout.Token);
            Assert.Equal(Enumerable.Range(1, DtlsDatagramReceiver.Capacity).Append(last).Append(last + 1), received);
            // 当入队积压/挂起的读取遇到传输代次改变时，处理者仍可按收到报文时的代次筛除旧数据。
            Assert.All(epochs.SkipLast(1), x => Assert.Equal(1, x));
            Assert.Equal(2, epochs[^1]);
        }
        finally { allowFirst.Set(); await timeout.CancelAsync(); await run; }

        async ValueTask<int> Receive(Memory<byte> buffer, CancellationToken token)
        {
            int value = ++reads;
            if (value == 2) await firstStarted.Task.WaitAsync(token);
            if (value == last)
            {
                burstFinished.SetResult();
                await allowLast.Task.WaitAsync(token);
            }
            if (value > last + 1) await Task.Delay(Timeout.Infinite, token);
            buffer.Span[0] = (byte)value;
            return 1;
        }

        bool Consume(ReadOnlyMemory<byte> bytes, int capturedEpoch)
        {
            if (received.Count == 0)
            {
                firstStarted.SetResult();
                allowFirst.Wait(timeout.Token);
            }
            int value = bytes.Span[0];
            received.Add(value);
            epochs.Add(capturedEpoch);
            if (value == DtlsDatagramReceiver.Capacity) lastKept.SetResult();
            return value != last + 1;
        }
    }

    [Fact]
    public async Task ConsumerFailureCancelsAndJoinsPendingReceive()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var reading = new ManualResetEventSlim();
        var receiver = new DtlsDatagramReceiver();
        int calls = 0;
        bool joined = false;
        var run = receiver.RunAsync(new byte[8], Receive, () => 0, (_, _) =>
        {
            reading.Wait(timeout.Token);
            throw new IOException("consumer failed");
        }, timeout.Token);
        Assert.Equal("consumer failed", (await Assert.ThrowsAsync<IOException>(() => run)).Message);
        Assert.True(joined);

        async ValueTask<int> Receive(Memory<byte> buffer, CancellationToken token)
        {
            if (++calls == 1) return 1;
            reading.Set();
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { joined = true; }
            return 0;
        }
    }

    [Fact]
    public async Task SocketFailureWakesProcessorAndPropagates()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var receiver = new DtlsDatagramReceiver();
        var run = receiver.RunAsync(new byte[8], (_, _) => throw new IOException("receive failed"),
            () => 0, (_, _) => throw new InvalidOperationException(), timeout.Token);
        Assert.Equal("receive failed", (await Assert.ThrowsAsync<IOException>(() => run)).Message);
    }

    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
