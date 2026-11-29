using System.Net.Sockets;
using System.Text;
using Tongyan.Vpn.Daemon.Options;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsReceiveTrialTests
{
    [Theory]
    [InlineData("0\n", 0)]
    [InlineData("1", 1)]
    [InlineData("2\r\n", 2)]
    [InlineData("", 0)]
    [InlineData("3", 0)]
    [InlineData("20", 0)]
    [InlineData(" 1", 0)]
    [InlineData("1\n2", 0)]
    [InlineData("2\r\n\n", 0)]
    public void OnlyAcceptsCompleteModeValues(string text, int expected)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(text));
        Assert.Equal(expected, DtlsReceiveTrial.ReadMode(stream));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PromotesWithinOneSessionAndReportsKernelReadback(bool skipBufferOnlyMode)
    {
        // 未绑定的 UDP 套接字就能校验 SO_RCVBUF。内核可按本机限制调整申请值。
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        int initial = socket.ReceiveBufferSize;
        var trial = new DtlsReceiveTrial(socket);
        Assert.True(trial.TryPromote(DtlsReceiveMode.Default));
        Assert.Equal(new DtlsReceiveSetting(DtlsReceiveMode.Default, 0, initial), trial.Snapshot());
        Assert.Equal(initial, socket.ReceiveBufferSize);

        using var reference = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        reference.ReceiveBufferSize = DtlsReceiveTrial.BufferRequestBytes;
        int effective = reference.ReceiveBufferSize;
        if (!skipBufferOnlyMode)
        {
            Assert.True(trial.TryPromote(DtlsReceiveMode.SocketBuffer));
            Assert.Equal(new DtlsReceiveSetting(DtlsReceiveMode.SocketBuffer, DtlsReceiveTrial.BufferRequestBytes, effective),
                trial.Snapshot());
        }
        Assert.True(trial.TryPromote(DtlsReceiveMode.BufferedReader));
        Assert.Equal(new DtlsReceiveSetting(DtlsReceiveMode.BufferedReader, DtlsReceiveTrial.BufferRequestBytes, effective),
            trial.Snapshot());
        Assert.Equal(effective, socket.ReceiveBufferSize);

        var highest = trial.Snapshot();
        Assert.True(trial.TryPromote(DtlsReceiveMode.Default));
        Assert.True(trial.TryPromote(DtlsReceiveMode.SocketBuffer));
        Assert.True(trial.TryPromote(DtlsReceiveMode.BufferedReader));
        Assert.Same(highest, trial.Snapshot());
    }

    [Fact]
    public void FailedSocketSettingDoesNotPublishPromotion()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        var trial = new DtlsReceiveTrial(socket);
        var initial = trial.Snapshot();
        socket.Dispose();
        Assert.False(trial.TryPromote(DtlsReceiveMode.BufferedReader));
        Assert.Same(initial, trial.Snapshot());
    }
}
