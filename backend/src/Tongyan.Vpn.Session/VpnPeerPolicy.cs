using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Session;

// 地址池用于识别 VPN 目的地址及生成拆分路由；转发授权始终取双方当前的会话策略。
public sealed class VpnPeerPolicy
{
    private readonly Ipv4Network[] pools;
    public IReadOnlyList<string> SplitIncludes { get; }
    private VpnPeerPolicy(Ipv4Network[] pools, List<string> routes) => (this.pools, SplitIncludes) = (pools, routes);

    public static bool Allows(string firstGroupId, VpnPeerAccess first, string secondGroupId, VpnPeerAccess second) =>
        firstGroupId == secondGroupId
            ? first.GroupAllowsIntraGroupAccess && second.GroupAllowsIntraGroupAccess &&
              first.AllowIntraGroupAccess && second.AllowIntraGroupAccess
            : first.AllowCrossGroupAccess && second.AllowCrossGroupAccess;

    public static bool TryCreate(VpnIdentity identity, out VpnPeerPolicy policy)
    {
        policy = null!;
        var group = identity.Group;
        var includes = new List<string>();
        var existing = new List<Ipv4Network>();
        if (!group.FullTunnel)
        {
            includes.AddRange(group.AllowedNetworks);
            // 已有包含或排除能覆盖整池时均不补更具体的路由，避免改变显式排除的优先级。
            foreach (string cidr in group.AllowedNetworks.Concat(group.ExcludedRoutes))
            {
                if (!Ipv4Network.TryParse(cidr, out var network)) return false;
                existing.Add(network);
            }
        }
        var ranges = new List<Ipv4Network>();
        foreach (string cidr in identity.OtherGroupAddressPools.Prepend(group.AddressPool).Distinct(StringComparer.Ordinal))
        {
            if (!Ipv4Network.TryParse(cidr, out var pool) || pool.Mask >= 0xfffffffe) return false;
            ranges.Add(pool);
            bool advertise = cidr == group.AddressPool
                ? group.AllowIntraGroupAccess && identity.AllowIntraGroupAccess
                : identity.AllowCrossGroupAccess;
            if (!group.FullTunnel && advertise && !existing.Any(n => n.Mask <= pool.Mask && n.Contains(pool.Address)))
                includes.Add(cidr);
        }
        policy = new(ranges.OrderBy(p => p.Address).ToArray(), includes);
        return true;
    }

    public bool IsClientAddress(uint address)
    {
        // 组地址池不重叠。二分定位，转发开销不随组数线性增长；网关仍走普通资源策略。
        int low = 0, high = pools.Length - 1;
        while (low <= high)
        {
            int middle = low + (high - low) / 2;
            var pool = pools[middle];
            uint broadcast = pool.Address | ~pool.Mask;
            if (address < pool.Address) high = middle - 1;
            else if (address > broadcast) low = middle + 1;
            else return address - pool.Address >= 2 && address < broadcast;
        }
        return false;
    }
}
