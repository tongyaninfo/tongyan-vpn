#!/bin/bash -p
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

fail() {
  printf 'Tongyan VPN IPv4 forwarding: %s\n' "$1" >&2
  exit 1
}

case "${TONGYAN_VPN_NETWORK_MODE-manual}" in
  manual) exit 0 ;;
  managed) ;;
  *) fail 'TONGYAN_VPN_NETWORK_MODE must be manual or managed.' ;;
esac

# 确认托管路由和 NAT 的运行依赖后，再修改宿主全局转发状态。
command -v ip >/dev/null || fail 'The ip command from iproute2 is required in managed mode.'
command -v nft >/dev/null || fail 'The nft command from nftables is required in managed mode.'

forwarding=/proc/sys/net/ipv4/ip_forward
IFS= read -r previous < "$forwarding" || fail 'Could not read net.ipv4.ip_forward.'
case "$previous" in
  1) exit 0 ;;
  0) ;;
  *) fail 'Unexpected net.ipv4.ip_forward value.' ;;
esac

# 只在启动前写这一个参数，常驻 Daemon 继续以只读方式检查。
printf '%s\n' 'Tongyan VPN IPv4 forwarding: enabling net.ipv4.ip_forward (previous value 0).'
printf '1\n' > "$forwarding" || fail 'Could not set net.ipv4.ip_forward to 1.'
if ! IFS= read -r current < "$forwarding" || [[ $current != 1 ]]; then
  fail 'Could not verify net.ipv4.ip_forward is 1 after the write.'
fi
printf '%s\n' 'Tongyan VPN IPv4 forwarding: net.ipv4.ip_forward is 1.'
