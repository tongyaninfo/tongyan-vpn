using System.Net.Sockets;
using System.Runtime.InteropServices;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsWireBatchTests
{
    private static readonly int[] Sizes = [2, 3, 4, 5];
    private const int Stride = 16;
    private static byte[] Wires() => Enumerable.Range(0, 4 * Stride).Select(i => (byte)(i / Stride + 1)).ToArray();

    [Fact]
    public void PartialSubmissionRetriesExactlyTheUnsentSuffix()
    {
        List<byte> firstInCall = [];
        int attempts = 0, polls = 0;
        var sender = new DtlsWireSender(UnusedSingle, (_, _) => { polls++; return true; },
            (ReadOnlySpan<byte> bytes, int stride, ReadOnlySpan<int> sizes, out SocketError error) =>
            {
                firstInCall.Add(bytes[0]);
                error = ++attempts == 2 ? SocketError.WouldBlock : SocketError.Success;
                return attempts == 2 ? -1 : 2;
            });
        var outcomes = new DtlsSendResult[4];
        sender.SendBatch(Wires(), Stride, Sizes, outcomes, outsideSsl: false);
        Assert.Equal(new byte[] { 1, 3, 3 }, firstInCall);
        Assert.Equal(1, polls);
        Assert.All(outcomes, x => Assert.Equal(DtlsSendResult.Sent, x));
        var counters = sender.BatchSnapshot();
        Assert.Equal(3L, counters.NativeCalls);
        Assert.Equal(4L, counters.NativeSubmittedPackets);
        Assert.Equal(1L, counters.PartialCalls);
        Assert.Equal(3L, counters.NativeCallsInsideSsl);
        Assert.Equal(counters.SampledNativeTotalUs, counters.SampledNativeInsideTotalUs);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PermanentFailurePreservesCommittedPrefix(bool pollFails)
    {
        int calls = 0;
        var sender = new DtlsWireSender(UnusedSingle, (_, _) => throw new SocketException((int)SocketError.ConnectionReset),
            (ReadOnlySpan<byte> bytes, int stride, ReadOnlySpan<int> sizes, out SocketError error) =>
            {
                error = ++calls == 1 ? SocketError.Success :
                    pollFails ? SocketError.WouldBlock : SocketError.MessageSize;
                return calls == 1 ? 2 : -1;
            });
        var results = new DtlsSendResult[4];
        sender.SendBatch(Wires(), Stride, Sizes, results);
        Assert.Equal(new[] { DtlsSendResult.Sent, DtlsSendResult.Sent, DtlsSendResult.UseTls, DtlsSendResult.UseTls }, results);
        Assert.NotNull(sender.Failure);
    }

    [Fact]
    public void PersistentPressureDropsOneAndPreservesLaterRecords()
    {
        int calls = 0;
        var sender = new DtlsWireSender(UnusedSingle, (_, _) => true,
            (ReadOnlySpan<byte> bytes, int stride, ReadOnlySpan<int> sizes, out SocketError error) =>
            {
                error = ++calls <= 2 ? SocketError.NoBufferSpaceAvailable : SocketError.Success;
                return calls <= 2 ? -1 : sizes.Length;
            });
        var results = new DtlsSendResult[4];
        sender.SendBatch(Wires(), Stride, Sizes, results);
        Assert.Equal(new[] { DtlsSendResult.Dropped, DtlsSendResult.Sent, DtlsSendResult.Sent, DtlsSendResult.Sent }, results);
        Assert.Null(sender.Failure);
    }

    [Fact]
    public void UnsupportedNativeCallFallsBackOnceAndKeepsDatagramBoundaries()
    {
        List<int> first = [], lengths = [];
        var sender = new DtlsWireSender((ReadOnlySpan<byte> bytes, SocketFlags flags, out SocketError error) =>
        { first.Add(bytes[0]); lengths.Add(bytes.Length); error = SocketError.Success; return bytes.Length; }, (_, _) => false,
        (ReadOnlySpan<byte> bytes, int stride, ReadOnlySpan<int> sizes, out SocketError error) =>
        { error = SocketError.OperationNotSupported; return -1; });
        var results = new DtlsSendResult[4];
        for (int i = 0; i < 2; i++) sender.SendBatch(Wires(), Stride, Sizes, results);
        Assert.Equal(new[] { 1, 2, 3, 4, 1, 2, 3, 4 }, first);
        Assert.Equal(Sizes.Concat(Sizes), lengths);
        Assert.Equal(1L, sender.BatchSnapshot().UnsupportedCalls);
        Assert.All(results, x => Assert.Equal(DtlsSendResult.Sent, x));
    }

    [Fact]
    public void RejectsInvalidNativeVectorBoundsBeforeSending()
    {
        var sender = new DtlsWireSender(UnusedSingle, (_, _) => false);
        Assert.Throws<ArgumentOutOfRangeException>(() => sender.SendBatch(new byte[12], 4, [4, 5], new DtlsSendResult[2]));
        Assert.Throws<ArgumentOutOfRangeException>(() => sender.SendBatch(new byte[11], 4, [4, 4, 4], new DtlsSendResult[3]));
        Assert.Throws<ArgumentOutOfRangeException>(() => sender.SendBatch(new byte[12], int.MaxValue, [1, 1], new DtlsSendResult[2]));
        Assert.Throws<ArgumentException>(() => sender.SendBatch(new byte[12], 4, [3, 3], new DtlsSendResult[3]));
    }

    [Fact]
    public void LinuxSocketPairPreservesLengthsOrderAndKernelPartialSubmission()
    {
        if (!OperatingSystem.IsLinux()) return;
        // 用匿名已连接数据报套接字验证真实 Linux ABI，整个测试不打开网络监听端口。
        var handles = new int[2];
        Assert.Equal(0, SocketPair(1, 2, 0, handles));
        using var output = new Socket(new SafeSocketHandle((IntPtr)handles[0], true));
        using var input = new Socket(new SafeSocketHandle((IntPtr)handles[1], true));
        output.Blocking = false;
        output.SendBufferSize = 8192;
        input.ReceiveTimeout = 1500;
        var native = LinuxDtlsBatchSocket.Create(output);
        Assert.NotNull(native);
        byte[] slots = Wires(), received = new byte[512];
        Assert.Equal(4, native!(slots, Stride, Sizes, out var error));
        Assert.Equal(SocketError.Success, error);
        for (int i = 0; i < Sizes.Length; i++)
        {
            Assert.Equal(Sizes[i], input.Receive(received));
            Assert.True(received.AsSpan(0, Sizes[i]).SequenceEqual(slots.AsSpan(i * Stride, Sizes[i])));
        }

        byte[] data = new byte[128];
        Array.Fill(data, (byte)0x7f);
        int[] equalSizes = [128, 128, 128, 128];
        var equalSlots = new byte[4 * data.Length];
        for (int i = 0; i < 4; i++) equalSlots.AsSpan(i * data.Length, data.Length).Fill((byte)(i + 1));
        int filled = 0;
        while (output.Send(data, SocketFlags.None, out error) == data.Length)
            Assert.InRange(++filled, 1, 512);
        Assert.Equal(SocketError.WouldBlock, error);
        Assert.True(filled >= 4);
        for (int i = 0; i < 2; i++) Assert.Equal(data.Length, input.Receive(received));
        Assert.Equal(2, native(equalSlots, data.Length, equalSizes, out error));
        Assert.Equal(-1, native(equalSlots.AsSpan(2 * data.Length), data.Length, equalSizes.AsSpan(2), out error));
        Assert.Equal(SocketError.WouldBlock, error);
        for (int i = 0; i < filled - 2; i++)
        {
            Assert.Equal(data.Length, input.Receive(received));
            Assert.True(received.AsSpan(0, data.Length).SequenceEqual(data));
        }
        Assert.Equal(2, native(equalSlots.AsSpan(2 * data.Length), data.Length, equalSizes.AsSpan(2), out error));
        for (int i = 0; i < 4; i++)
        {
            Assert.Equal(data.Length, input.Receive(received));
            Assert.True(received.AsSpan(0, data.Length).SequenceEqual(equalSlots.AsSpan(i * data.Length, data.Length)));
        }
    }

    private static int UnusedSingle(ReadOnlySpan<byte> bytes, SocketFlags flags, out SocketError error) =>
        throw new InvalidOperationException("Unexpected single datagram send.");

    [DllImport("libc", EntryPoint = "socketpair", SetLastError = true)]
    private static extern int SocketPair(int domain, int type, int protocol, [Out] int[] pair);
}
