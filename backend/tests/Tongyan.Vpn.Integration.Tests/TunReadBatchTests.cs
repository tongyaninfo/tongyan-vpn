using Tongyan.Vpn.Daemon.Options;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class TunReadBatchTests
{
    [Fact]
    public async Task BlockingReaderRunsOnNamedDedicatedThreadAndPropagatesIoError()
    {
        var failure = new IOException("synthetic read error");
        string? readerName = null;
        bool readerUsedPool = true;
        int errors = 0;
        Task work = DaemonHost.StartTunnelReader(1, (_, _) =>
        {
            readerName = Thread.CurrentThread.Name;
            readerUsedPool = Thread.CurrentThread.IsThreadPoolThread;
            throw failure;
        }, _ => Assert.Fail("No packet was read."), () => errors++, CancellationToken.None);

        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => work));
        Assert.False(readerUsedPool);
        Assert.Equal("vpn-tun-reader", readerName);
        Assert.Equal(1, errors);
    }

    [Theory]
    [InlineData(null, 1)]
    [InlineData("1", 1)]
    [InlineData("16", 16)]
    [InlineData("32", 32)]
    public void ParsesSupportedBatchSizes(string? setting, int expected)
        => Assert.Equal(expected, TunReadOptions.Parse(setting));

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("33")]
    public void InvalidBatchIsRejectedBeforeOpeningTheDevice(string setting)
        => Assert.Throws<InvalidTunReadConfigurationException>(() => TunReadOptions.Parse(setting));

    [Theory]
    [InlineData(1, 1024)]
    [InlineData(16, 64)]
    [InlineData(32, 32)]
    public void ContinuousPacketsKeepOrderAndRecheckReadinessAtTheBatchLimit(int batch, int expectedPolls)
    {
        using var stop = new CancellationTokenSource();
        int readCount = 0, routed = 0, polls = 0;
        DaemonHost.RunTunnelReader(batch, (buffer, wait) =>
        {
            if (wait) polls++;
            buffer[0] = (byte)readCount++;
            return 1;
        }, packet =>
        {
            Assert.Equal(1, packet.Length);
            Assert.Equal((byte)routed++, packet[0]);
            if (routed == 1024) stop.Cancel();
        }, () => Assert.Fail("Unexpected read error"), stop.Token);
        Assert.Equal(1024, readCount);
        Assert.Equal(expectedPolls, polls);
    }

    [Fact]
    public void EmptyReadsReturnToPollingAndCancellationStopsMidBatch()
    {
        using var stop = new CancellationTokenSource();
        int[] sizes = [0, 8, 3, 0, 0, 1];
        var waits = new List<bool>();
        var packetSizes = new List<int>();
        DaemonHost.RunTunnelReader(32, (_, wait) =>
        {
            int size = sizes[waits.Count];
            waits.Add(wait);
            return size;
        }, packet =>
        {
            packetSizes.Add(packet.Length);
            if (packetSizes.Count == 3) stop.Cancel();
        }, () => Assert.Fail("Unexpected read error"), stop.Token);
        Assert.Equal([true, true, false, false, true, true], waits);
        Assert.Equal([8, 3, 1], packetSizes);
    }

    [Fact]
    public void IsolatedPacketsBackOffEmptyReadsAndBurstProbingResumes()
    {
        using var stop = new CancellationTokenSource();
        int delivered = 0, emptyProbes = 0;
        var polls = new List<int>();
        DaemonHost.RunTunnelReader(32, (_, wait) =>
        {
            if (wait) polls.Add(delivered);
            // 16 个孤立包之后持续供包，应在有限次 poll 内恢复连续读取。
            if (!wait && delivered <= 16)
            {
                emptyProbes++;
                return 0;
            }
            return 1;
        }, _ =>
        {
            if (++delivered == 64) stop.Cancel();
        }, () => Assert.Fail("Unexpected read error"), stop.Token);
        Assert.Equal(2, emptyProbes);
        Assert.Equal(Enumerable.Range(0, 17).Append(48), polls);
    }

    [Fact]
    public void DeviceFailureEndsTheBurstAndIsReportedOnce()
    {
        int routed = 0, errors = 0;
        var failure = new IOException("synthetic read error");
        var result = Assert.Throws<IOException>(() => DaemonHost.RunTunnelReader(16,
            (_, wait) => wait ? 1 : throw failure, _ => routed++, () => errors++, CancellationToken.None));
        Assert.Same(failure, result);
        Assert.Equal(1, routed);
        Assert.Equal(1, errors);
    }
}
