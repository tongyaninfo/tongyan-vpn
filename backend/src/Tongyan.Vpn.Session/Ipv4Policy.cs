using System.Buffers.Binary;

namespace Tongyan.Vpn.Session;

// 认证时编译一次策略快照，两个方向都验证租约及对端地址；路由通告不构成授权。
public sealed class Ipv4Policy
{
    private readonly uint _assigned;
    public uint AssignedAddress => _assigned;
    private readonly Ipv4Network[] _networks;
    private Ipv4Policy(uint assigned, Ipv4Network[] networks) => (_assigned, _networks) = (assigned, networks);

    public static bool TryCreate(string assignedAddress, IReadOnlyList<string> allowedNetworks, out Ipv4Policy policy)
    {
        policy = null!;
        if (!Ipv4Network.TryAddress(assignedAddress, out var assigned)) return false;
        var networks = new Ipv4Network[allowedNetworks.Count];
        for (int i = 0; i < networks.Length; i++)
            if (!Ipv4Network.TryParse(allowedNetworks[i], out networks[i])) return false;
        policy = new Ipv4Policy(assigned, networks);
        return true;
    }

    public bool AllowsOutbound(ReadOnlySpan<byte> packet) =>
        TryReadEndpoints(packet, out var src, out var dst) && src == _assigned && AllowsRemote(dst);
    public bool AllowsInbound(ReadOnlySpan<byte> packet) =>
        TryReadEndpoints(packet, out var src, out var dst) && dst == _assigned && AllowsRemote(src);

    public bool AllowsRemote(uint remote)
    {
        foreach (var net in _networks)
            if (net.Contains(remote)) return true;
        return false;
    }

    public static bool TryGetDestination(ReadOnlySpan<byte> packet, out string address)
    {
        address = "";
        if (!TryGetDestinationValue(packet, out var dst)) return false;
        address = Ipv4Network.Format(dst);
        return true;
    }

    public static bool TryGetDestinationValue(ReadOnlySpan<byte> packet, out uint address) =>
        TryReadEndpoints(packet, out _, out address);

    public static bool TryReadEndpoints(ReadOnlySpan<byte> packet, out uint src, out uint dst)
    {
        src = dst = 0;
        // 当前 IPv4 配置拒绝 IP 选项（包含源路由）及带有截断/尾随数据的包。
        if (packet.Length < 20 || packet[0] != 0x45 || BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length)
            return false;
        src = BinaryPrimitives.ReadUInt32BigEndian(packet[12..]);
        dst = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);
        return true;
    }
}
