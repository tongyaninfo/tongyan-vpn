#!/usr/bin/env bash
set -euo pipefail

# 只在已批准的 Linux 隔离环境运行。所有设备、路由与 nft 表都随匿名网络命名空间释放。
if [[ $# == 1 ]]; then
  runner=$(realpath "$1")
  [[ -x "$runner" && $(uname -s) == Linux ]]
  exec unshare --net --mount --propagation private -- bash "$0" --isolated "$runner"
fi
if [[ $# != 2 || $1 != --isolated || ! -x $2 ]]; then
  echo 'Usage: bash scripts/check-managed-network.sh /absolute/path/to/Tongyan.Vpn.LocalClientCheck' >&2
  exit 2
fi
if [[ $(readlink /proc/self/ns/net) == "$(readlink /proc/1/ns/net)" ||
      $(readlink /proc/self/ns/mnt) == "$(readlink /proc/1/ns/mnt)" ||
      $(ip -o link show | awk -F': ' '{print $2}') != lo ]]; then
  echo 'Expected an empty private network and mount namespace.' >&2
  exit 2
fi
mount --make-rprivate /
mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
install -d -m 0700 /run/tvcheck-state
network_prepare=$(realpath "${BASH_SOURCE[0]%/*}/../deploy/systemd/prepare-network.sh")
# 独立命名空间从关闭转发起步，实际执行部署启动脚本后核对内核运行值。
sysctl -q -w net.ipv4.ip_forward=0
baseline_rp_filter=$(sysctl -n net.ipv4.conf.all.rp_filter)
sysctl -q -w net.ipv4.conf.all.rp_filter=1
env -u TONGYAN_VPN_NETWORK_MODE "$network_prepare"
[[ $(sysctl -n net.ipv4.ip_forward) == 0 ]]
TONGYAN_VPN_NETWORK_MODE=manual "$network_prepare"
[[ $(sysctl -n net.ipv4.ip_forward) == 0 ]]
TONGYAN_VPN_NETWORK_MODE=managed "$network_prepare"
[[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]
TONGYAN_VPN_NETWORK_MODE=managed "$network_prepare"
[[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]
[[ $(sysctl -n net.ipv4.conf.all.rp_filter) == 1 ]]
sysctl -q -w "net.ipv4.conf.all.rp_filter=$baseline_rp_filter"
echo 'Verified managed startup enables forwarding, preserves rp_filter, and is repeatable. Manual and unset modes skip it.'
runner=$2
unshare --net -- sleep 100 &
peer=$!
trap 'kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true' EXIT
for ((i=0; i<100; i++)); do
  [[ -e /proc/$peer/ns/net ]] || exit 1
  [[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
  sleep 0.02
done
[[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]]
ip link set lo up
ip tuntap add dev tvcheck0 mode tun
ip address add 192.0.2.1/28 dev tvcheck0
ip link set tvcheck0 up
ip link add tvout0 type veth peer name tvpeer0
ip link set tvpeer0 netns "$peer"
ip address add 198.18.0.1/30 dev tvout0
ip link set tvout0 up
ip link add tvout1 type veth peer name tvpeer1
ip link set tvpeer1 netns "$peer"
ip address add 198.18.0.5/30 dev tvout1
ip link set tvout1 up
peer_ip() { nsenter --target "$peer" --net -- ip "$@"; }
peer_ip link set lo up
peer_ip address add 198.18.0.2/30 dev tvpeer0
peer_ip link set tvpeer0 up
peer_ip address add 198.18.0.6/30 dev tvpeer1
peer_ip link set tvpeer1 up
peer_ip address add 203.0.113.10/32 dev lo
peer_ip address add 203.0.113.20/32 dev lo
ip route add default via 198.18.0.2 dev tvout0
ip route add table 154 203.0.113.20/32 via 198.18.0.6 dev tvout1
ip rule add priority 1000 from 192.0.2.2/32 to 203.0.113.20/32 iif tvcheck0 lookup 154
# 多出口的合法回包可能从非默认路径进入，隔离拓扑使用宽松反向路径检查。
sysctl -q -w net.ipv4.conf.tvout1.rp_filter=2
nft add table ip tvcheck_external
# 模拟从旧版升级：原有项目专表绑定一张已退役的网卡，池的直连路由是外部预置的。
nft -f - <<'NFT'
table ip tongyan_vpn {
    chain ownership {
        return comment "tongyan-vpn:v1:tvcheck0"
    }
    chain postrouting {
        type nat hook postrouting priority 99; policy accept;
        iifname != "tvcheck0" return comment "tongyan-vpn:v1:nat"
        oifname != "retired0" return comment "tongyan-vpn:v1:nat"
        ip saddr 192.0.2.0/28 masquerade comment "tongyan-vpn:v1:nat"
    }
}
NFT
peer_nft() { nsenter --target "$peer" --net -- nft "$@"; }
peer_nft -f - <<'NFT'
table ip tvcheck_observe {
    counter default_path {}
    counter policy_path {}
    counter changed_path {}
    counter host_source {}
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        iifname "tvpeer0" ip saddr 198.18.0.1 ip daddr 203.0.113.10 icmp type echo-request icmp id 9 counter name default_path
        iifname "tvpeer1" ip saddr 198.18.0.5 ip daddr 203.0.113.20 icmp type echo-request icmp id 1 counter name policy_path
        iifname "tvpeer0" ip saddr 198.18.0.1 ip daddr 203.0.113.20 icmp type echo-request icmp id 10 counter name changed_path
        iifname "tvpeer0" ip saddr 192.0.2.1 ip daddr 203.0.113.10 udp dport 45501 counter name host_source
    }
}
NFT
"$runner" --managed-network-kernel-check
for counter in default_path policy_path changed_path host_source; do
  peer_nft list counter ip tvcheck_observe "$counter" | grep -Eq 'packets [1-9][0-9]* '
  echo "Verified incoming interface and source at peer: $counter"
done

# 停用后保留原来的直连路由与第三方 nft 表，仅收回本次补上的组地址池路由。
ip -4 route show exact 192.0.2.0/28 | grep -q 'dev tvcheck0'
[[ -z $(ip -4 route show exact 198.51.100.0/28) ]]
nft list table ip tvcheck_external >/dev/null
if nft list table ip tongyan_vpn >/dev/null 2>&1; then
  echo 'Managed nftables table was left behind.' >&2
  exit 1
fi
