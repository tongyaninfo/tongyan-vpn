#!/bin/bash
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
source "${BASH_SOURCE[0]%/*}/tun-control.sh"

fail() {
  printf 'Tongyan VPN TUN: %s\n' "$1" >&2
  exit 1
}

provision=${TONGYAN_VPN_TUN_PROVISION-auto}
case "$provision" in
  auto|external) ;;
  *) fail 'TONGYAN_VPN_TUN_PROVISION must be auto or external.' ;;
esac

if [[ $provision == external && ! -d $tun_state ]]; then exit 0; fi
tun_service_uid=$(id -u tongyan-vpn)
tun_control_lock || fail 'Could not lock the protected TUN state directory.'
tun_recover || fail 'Could not recover a pending TUN rename.'

persist=no
if [[ ${TONGYAN_VPN_TUN+x} ]]; then
  name=$TONGYAN_VPN_TUN
elif [[ -e $tun_name_file || -L $tun_name_file ]]; then
  name=$(tun_read_name) || fail 'Invalid saved TUN interface name.'
else
  name=$tun_default
  legacy_data=${TONGYAN_VPN_DATA:-/var/lib/tongyan-vpn}
  # 旧进程已启动且有实例数据库时，保留原专用设备。这里只检查文件存在，不读取数据库。
  if [[ -f $legacy_data/daemon.lock && ! -L $legacy_data/daemon.lock &&
        -s $legacy_data/vpn.sqlite3 && ! -L $legacy_data/vpn.sqlite3 && -d /sys/class/net/vpn0 ]] && tun_owned_device vpn0; then
    name=vpn0
  fi
  persist=yes
fi
tun_valid_name "$name" || fail 'Invalid TUN interface name.'

tun_write_state "$tun_access_file" no || fail 'Could not lock the deployment TUN choice.'
if [[ $provision == external ]]; then exit 0; fi
[[ -c /dev/net/tun ]] || fail '/dev/net/tun is unavailable. Enable kernel TUN support for this service.'
command -v ip >/dev/null || fail 'The ip command from iproute2 is required for automatic provisioning.'

# 现网可能已给专用 TUN 配置地址、MTU 和路由。复用前识别设备类型，避免改动同名网卡或 TAP。
interface="/sys/class/net/$name"
if [[ -e "$interface" ]]; then
  if ! [[ -r "$interface/tun_flags" ]] || ! read -r flags < "$interface/tun_flags" ||
     ! [[ "$flags" =~ ^0x[[:xdigit:]]+$ ]] || ! (( (flags & 0x3) == 1 )); then
    fail "Interface $name already exists and is not a TUN device."
  fi
  if [[ $name == vpn0 && ! ${TONGYAN_VPN_TUN+x} && ${TONGYAN_VPN_TUN_ADOPT_LEGACY-} == 1 ]] && tun_owned_device "$name"; then
    alias=$(cat -- "$interface/ifalias") || fail 'Could not read legacy TUN ownership marker.'
    [[ -n $alias ]] || tun_ip link set dev "$name" alias "$tun_alias" || fail 'Could not mark the legacy TUN.'
  fi
else
  # 只创建本实例缺失的 TUN，交给服务账号附加。主机重启后由同一启动步骤重建。
  tun_ip tuntap add dev "$name" mode tun user tongyan-vpn || fail "Could not create $name for tongyan-vpn."
  if ! tun_ip link set dev "$name" alias "$tun_alias" || ! tun_ip link set dev "$name" up; then
    tun_ip tuntap del dev "$name" mode tun || fail "Could not prepare or roll back the newly created $name."
    fail "Could not prepare $name. The new TUN was rolled back."
  fi
fi

if [[ $persist == yes ]]; then
  tun_write_state "$tun_name_file" "$name" || fail 'Could not save the selected TUN name.'
fi
if [[ ! ${TONGYAN_VPN_TUN+x} ]]; then
  tun_write_state "$tun_access_file" yes || fail 'Could not initialize controlled TUN rename state.'
fi
