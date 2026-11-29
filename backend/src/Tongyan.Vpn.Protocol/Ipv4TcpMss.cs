using System.Buffers.Binary;

namespace Tongyan.Vpn.Protocol;

public static class Ipv4TcpMss
{
    // 修改已有 MSS 的 SYN/SYN-ACK。常规数据与 ACK 在读取固定头部后直接返回。
    public static bool TryClamp(Span<byte> packet, int mtu)
    {
        if (packet.Length < 44 || packet[0] >> 4 != 4 || packet[9] != 6 || mtu is < 576 or > ushort.MaxValue)
            return false;
        int ipLength = (packet[0] & 15) * 4;
        if (ipLength < 20 || packet.Length < ipLength + 24 || (packet[ipLength + 13] & 7) != 2)
            return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length ||
            (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0xbfff) != 0)
            return false;
        var tcp = packet[ipLength..];
        int tcpLength = (tcp[12] >> 4) * 4;
        if (tcpLength < 24 || tcpLength > tcp.Length) return false;
        int offset = FindMss(tcp[..tcpLength]);
        if (offset < 0) return false;
        ushort previous = BinaryPrimitives.ReadUInt16BigEndian(tcp[offset..]);
        // RFC 6691 按固定 IPv4/TCP 头计算 MSS；可变选项由 TCP 发送方在分段时扣除。
        ushort ceiling = (ushort)(mtu - 40);
        if (previous <= ceiling || !ValidIpOptions(packet[20..ipLength])) return false;

        // 仅对确实需要修改的 SYN 验证原始校验和；任何畸形输入保持原字节。
        if (Fold(Sum(packet[..ipLength])) != 0xffff ||
            Fold(Sum(packet[12..20]) + 6u + (uint)tcp.Length + Sum(tcp)) != 0xffff)
            return false;
        ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(tcp[16..]);
        BinaryPrimitives.WriteUInt16BigEndian(tcp[offset..], ceiling);
        // RFC 1624 的补码增量更新。奇数偏移时两个 MSS 字节分属相邻的 16 位校验字，权重互换。
        if ((offset & 1) != 0)
        {
            previous = BinaryPrimitives.ReverseEndianness(previous);
            ceiling = BinaryPrimitives.ReverseEndianness(ceiling);
        }
        uint updated = (uint)(ushort)~checksum + (uint)(ushort)~previous + ceiling;
        BinaryPrimitives.WriteUInt16BigEndian(tcp[16..], (ushort)~Fold(updated));
        return true;
    }

    private static int FindMss(ReadOnlySpan<byte> header)
    {
        int mss = -1;
        for (int i = 20; i < header.Length;)
        {
            byte kind = header[i];
            if (kind == 0) return header[(i + 1)..].IndexOfAnyExcept((byte)0) < 0 ? mss : -1;
            if (kind == 1) { i++; continue; }
            if (i + 2 > header.Length) return -1;
            int length = header[i + 1];
            if (length < 2 || length > header.Length - i || kind is 19 or 29) return -1;
            if (kind == 2)
            {
                if (length != 4 || mss >= 0) return -1;
                mss = i + 2;
            }
            if ((kind == 3 && length != 3) || (kind == 4 && length != 2) ||
                (kind == 5 && (length < 10 || (length - 2) % 8 != 0)) || (kind == 8 && length != 10))
                return -1;
            i += length;
        }
        return mss;
    }

    private static bool ValidIpOptions(ReadOnlySpan<byte> options)
    {
        for (int i = 0; i < options.Length;)
        {
            int kind = options[i];
            if (kind == 0) return options[(i + 1)..].IndexOfAnyExcept((byte)0) < 0;
            if (kind == 1) { i++; continue; }
            // 源路由的 TCP 伪头目的地址可能不同；此路径保留其原始报文。
            if (kind is 131 or 137 || i + 2 > options.Length) return false;
            int length = options[i + 1];
            if (length < 2 || length > options.Length - i) return false;
            i += length;
        }
        return true;
    }

    private static uint Sum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        while (bytes.Length >= 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes);
            bytes = bytes[2..];
        }
        return bytes.IsEmpty ? sum : sum + ((uint)bytes[0] << 8);
    }

    private static ushort Fold(uint sum)
    {
        sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)((sum & 0xffff) + (sum >> 16));
    }
}
