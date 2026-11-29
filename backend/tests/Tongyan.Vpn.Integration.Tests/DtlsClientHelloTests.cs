using System.Buffers.Binary;
using System.Net.Sockets;
using Tongyan.Vpn.Daemon.Workers;
using Xunit;

namespace Tongyan.Vpn.Integration.Tests;

public sealed class DtlsClientHelloTests
{
    // RFC 6347 的无分片 DTLS 1.2 ClientHello，使用合成会话标识。实际 Finished 校验交给原生库。
    private static (byte[] Datagram, byte[] Id) Hello()
    {
        var id = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var wire = new byte[99];
        wire[0] = 22;
        wire[1] = 0xfe;
        wire[2] = 0xff;
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(11), (ushort)(wire.Length - 13));
        wire[13] = 1;
        wire[16] = wire[24] = (byte)(wire.Length - 25);
        wire[25] = 0xfe;
        wire[26] = 0xfd;
        wire[59] = 32;
        id.CopyTo(wire, 60);
        wire[94] = 2;
        wire[95] = 0xc0;
        wire[96] = 0x30;
        wire[97] = 1;
        // wire[98] 是唯一的 null 压缩方法。
        return (wire, id);
    }

    [Fact]
    public void AcceptsBoundSessionAndRestrictsTheFirstRecord()
    {
        var (wire, id) = Hello();
        Assert.True(DtlsTrialChannel.MatchesClientHello(wire, id));
        byte[] combined = [.. wire, .. wire];
        Assert.True(DtlsTrialChannel.MatchesClientHello(combined, id));
        wire[60] ^= 1;
        Assert.False(DtlsTrialChannel.MatchesClientHello(wire, id));
    }

    [Theory]
    [InlineData(0, 23)]
    [InlineData(3, 1)]
    [InlineData(13, 2)]
    [InlineData(21, 1)]
    [InlineData(24, 2)]
    [InlineData(26, 0xff)]
    [InlineData(59, 0)]
    public void RejectsIncorrectRecordAndTruncatedLengths(int index, byte value)
    {
        var (wire, id) = Hello();
        Assert.False(DtlsTrialChannel.MatchesClientHello(wire.AsSpan(0, 91), id));
        Assert.False(DtlsTrialChannel.MatchesClientHello(wire.AsSpan(0, wire.Length - 1), id));
        wire[index] = value;
        Assert.False(DtlsTrialChannel.MatchesClientHello(wire, id));
    }

    [Theory]
    [InlineData(SocketError.WouldBlock, true)]
    [InlineData(SocketError.NoBufferSpaceAvailable, true)]
    [InlineData(SocketError.MessageSize, false)]
    [InlineData(SocketError.NetworkUnreachable, false)]
    public void SeparatesTransientPressureFromPathFailure(SocketError error, bool expected)
        => Assert.Equal(expected, DtlsTrialChannel.IsSendPressure(error));
}
