using System.Buffers.Binary;
using System.Globalization;
using System.Net;

namespace Tongyan.Vpn.Session;

internal readonly record struct Ipv4Network(uint Address, uint Mask)
{
    public static bool TryParse(string? cidr, out Ipv4Network network)
    {
        network = default;
        if (cidr == null) return false;
        var pair = cidr.Split('/');
        if (pair.Length != 2 || !TryAddress(pair[0], out var address) ||
            !int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) || prefix > 32)
            return false;
        uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        if ((address & mask) != address) return false;
        network = new(address, mask);
        return true;
    }

    public static bool TryAddress(string? text, out uint value)
    {
        value = 0;
        // 仅接受四段十进制形式，避免整数、八进制缩写与策略文本产生歧义。
        if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            ip.ToString() != text) return false;
        value = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        return true;
    }

    public static string Format(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes).ToString();
    }

    public bool Contains(uint address) => (address & Mask) == Address;
}
