using System.Buffers.Binary;
using Tongyan.Vpn.Protocol;
using Xunit;

namespace Tongyan.Vpn.Protocol.Tests;

public sealed class Ipv4TcpMssTests
{
    [Theory]
    [InlineData(0, 1399, 2)]
    [InlineData(1, 1280, 0x12)]
    [InlineData(2, 576, 0xc2)]
    [InlineData(3, 1400, 2)]
    public void OnlyMssAndChecksumChangeAndMatchFullRecalculation(int padding, int mtu, byte flags)
    {
        byte[] options = [.. Enumerable.Repeat((byte)1, padding), 2, 4, 5, 180, 0];
        byte[] packet = Create(options, flags: flags, ipOptions: [1, 1, 0, 0], data: [42, 18, 57]);
        var expected = (byte[])packet.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(expected.AsSpan(24 + 20 + padding + 2), (ushort)(mtu - 40));
        Recalculate(expected);
        Assert.True(Ipv4TcpMss.TryClamp(packet, mtu));
        Assert.Equal(expected, packet);
        Assert.False(Ipv4TcpMss.TryClamp(packet, mtu));
    }

    [Fact]
    public void SkipsSignedFragmentedMalformedAbsentAndSmallerMssWithoutTouchingBytes()
    {
        byte[] opt = [2, 4, 5, 180];
        byte[] original = Create(opt);
        List<byte[]> packets = [Create([]), Create([2, 4, 4, 176]), Create([.. opt, .. opt]),
            Create([.. opt, 19, 18, .. new byte[16]]), Create([29, 4, 1, 2, .. opt]),
            Create([.. opt, 8, 8, 0, 0, 0, 0, 0, 0]), Create([.. opt, 99, 15, 0, 0]),
            Create([2, 1, 0, 0]), Create([.. opt, 0, 1]), Create(opt, flags: 16),
            Create(opt, flags: 3), Create(opt, flags: 6), Create(opt, ipOptions: [111, 9, 4, 0]),
            Create(opt, fragment: 0x2000), Create(opt, fragment: 1), Create(opt, fragment: 0x8000)];
        foreach (int index in new[] { 0, 3, 9, 10, 32, 36 })
        {
            var corrupted = (byte[])original.Clone();
            corrupted[index] ^= 0x10;
            packets.Add(corrupted);
        }
        for (int i = 0; i < original.Length; i++) packets.Add(original[..i]);
        foreach (byte[] packet in packets)
        {
            var before = (byte[])packet.Clone();
            Assert.False(Ipv4TcpMss.TryClamp(packet, 1399));
            Assert.Equal(before, packet);
        }
    }

    private static byte[] Create(byte[] options, byte flags = 2, byte[]? ipOptions = null,
        ushort fragment = 0x4000, byte[]? data = null)
    {
        int ip = 20 + (ipOptions?.Length ?? 0), tcp = 20 + (options.Length + 3) / 4 * 4;
        byte[] packet = new byte[ip + tcp + (data?.Length ?? 0)];
        packet[0] = (byte)(0x40 | (ip / 4));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6), fragment);
        packet[8] = 64;
        packet[9] = 6;
        packet[12] = 10;
        packet[15] = 1;
        packet[16] = 10;
        packet[19] = 2;
        ipOptions?.CopyTo(packet, 20);
        packet[ip + 1] = 80;
        packet[ip + 3] = 35;
        packet[ip + 12] = (byte)(tcp / 4 << 4);
        packet[ip + 13] = flags;
        options.CopyTo(packet, ip + 20);
        data?.CopyTo(packet, ip + tcp);
        Recalculate(packet);
        return packet;
    }

    private static void Recalculate(byte[] packet)
    {
        int ip = (packet[0] & 15) * 4, tcp = packet.Length - ip;
        packet[10] = packet[11] = packet[ip + 16] = packet[ip + 17] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Checksum(packet[..ip]));
        byte[] pseudo = [.. packet[12..20], 0, 6, (byte)(tcp >> 8), (byte)tcp, .. packet[ip..]];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ip + 16), Checksum(pseudo));
    }

    // 以逐字节权重独立全量计算，覆盖奇数选项偏移与奇数 TCP 段长度。
    private static ushort Checksum(byte[] bytes)
    {
        int sum = 0;
        for (int i = 0; i < bytes.Length; i++) sum += bytes[i] << (i % 2 == 0 ? 8 : 0);
        while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
        return (ushort)~sum;
    }
}
