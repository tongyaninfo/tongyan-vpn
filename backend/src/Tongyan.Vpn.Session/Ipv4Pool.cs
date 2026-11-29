namespace Tongyan.Vpn.Session;

public sealed class Ipv4Pool
{
    private readonly Ipv4Network _network;
    private Ipv4Pool(Ipv4Network network) => _network = network;

    public string Netmask => Ipv4Network.Format(_network.Mask);
    public bool ContainsAssignable(string address) => Ipv4Network.TryAddress(address, out uint ip) &&
        ContainsAssignable(ip);
    private bool ContainsAssignable(uint ip) => (ulong)ip >= (ulong)_network.Address + 2 && ip < (_network.Address | ~_network.Mask);
    public bool TryGetAssignableAddress(uint ip, out string address)
    {
        address = ContainsAssignable(ip) ? Ipv4Network.Format(ip) : "";
        return address.Length != 0;
    }
    public static bool TryParse(string cidr, out Ipv4Pool pool)
    {
        pool = null!;
        if (!Ipv4Network.TryParse(cidr, out var network) || network.Mask >= 0xfffffffe) return false;
        pool = new Ipv4Pool(network);
        return true;
    }

    public bool TryAllocate(IEnumerable<string> used, out string address)
    {
        var occupied = new HashSet<uint>();
        foreach (var entry in used)
            if (Ipv4Network.TryAddress(entry, out var ip)) occupied.Add(ip);
        return TryAllocateAddress(occupied.Contains, out address);
    }

    // Daemon 已维护全站租约索引。仅枚举当前地址池的候选地址，也能排除组改池后遗留的租约。
    public bool TryAllocateAddress(Func<uint, bool> occupied, out string address)
    {
        // 网络地址、首个主机（网关）及广播地址均不发给客户端。
        ulong broadcast = _network.Address | ~_network.Mask;
        for (ulong candidate = (ulong)_network.Address + 2; candidate < broadcast; candidate++)
        {
            if (occupied((uint)candidate)) continue;
            address = Ipv4Network.Format((uint)candidate);
            return true;
        }
        address = "";
        return false;
    }
}
