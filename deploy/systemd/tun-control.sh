#!/bin/bash
# 由启动预检和特权重命名单元共同使用。状态目录仅对 root 可写。
tun_state=/var/lib/tongyan-vpn-tun
tun_name_file=$tun_state/name
tun_intent_file=$tun_state/rename.intent
tun_access_file=$tun_state/rename.allowed
tun_default=tongyanvpn0
tun_alias=tongyan-vpn:tun:v1
tun_name_pattern='[A-Za-z0-9_-]{1,15}'
tun_index_pattern='[1-9][0-9]{0,9}'

tun_valid_name() { [[ $1 =~ ^${tun_name_pattern}$ ]]; }

tun_control_lock() {
  [[ -d $tun_state && ! -L $tun_state && -O $tun_state ]] || return 1
  exec {tun_lock}<"$tun_state" || return 1
  flock -n "$tun_lock"
}

tun_read_name() {
  local value
  [[ -f $tun_name_file && ! -L $tun_name_file ]] || return 1
  IFS= read -r -n 17 value < "$tun_name_file" && tun_valid_name "$value" || return 1
  printf '%s\n' "$value"
}

tun_write_state() {
  local path=$1 value=$2 next=$1.next
  # 文件锁序列化写入。固定的临时文件可在进程意外退出后复用。
  [[ ! -L $next && ! -L $path ]] || return 1
  (umask 027; printf '%s\n' "$value" > "$next") && chmod 0640 -- "$next" &&
    timeout -k 0.1s 1s sync -d -- "$next" && mv -T -- "$next" "$path"
}

tun_ip() { timeout -k 0.1s 1s ip "$@"; }

tun_owned_device() {
  local interface=/sys/class/net/$1 flags owner
  IFS= read -r flags < "$interface/tun_flags" && [[ $flags =~ ^0x[0-9A-Fa-f]+$ ]] &&
    (( (flags & 0x0803) == 0x0801 )) && # IFF_PERSIST | IFF_TUN
    IFS= read -r owner < "$interface/owner" && [[ $owner == "$tun_service_uid" ]]
}

tun_matches() {
  local interface=/sys/class/net/$1 index alias
  [[ -d $interface ]] && tun_owned_device "$1" &&
    IFS= read -r index < "$interface/ifindex" && [[ $index == "$2" ]] &&
    IFS= read -r alias < "$interface/ifalias" && [[ $alias == "$tun_alias" ]]
}

tun_is_up() {
  local flags
  IFS= read -r flags < "/sys/class/net/$1/flags" && [[ $flags =~ ^0x[0-9A-Fa-f]+$ ]] && (( flags & 1 ))
}

tun_name_exists() { tun_ip link show dev "$1" >/dev/null 2>&1; }

tun_can_lower() {
  local name=$1 routes line addresses local_ipv6
  # down/up 重建内核直连路由和自动 IPv6 链路本地地址。遇到其他配置则保留原链路。
  routes=$(tun_ip -o -4 route show table all dev "$name" && tun_ip -o -6 route show table all dev "$name") || return 1
  while IFS= read -r line; do
    [[ -z $line || " $line " == *' proto kernel '* ]] || return 1
  done <<< "$routes"
  addresses=$(tun_ip -o -6 address show dev "$name") || return 1
  local_ipv6='[[:space:]]inet6[[:space:]]fe80:[^[:space:]]+/64[[:space:]]scope[[:space:]]link[[:space:]]'
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    [[ $line =~ $local_ipv6 && ( " $line " == *' proto kernel_ll '* || " $line " == *' stable-privacy '* ) ]] || return 1
  done <<< "$addresses"
}

tun_restore() {
  local old=$1 new=$2 index=$3 reason
  if tun_matches "$old" "$index"; then
    tun_is_up "$old" || tun_ip link set dev "$old" up || return 1
  elif tun_matches "$new" "$index" && ! tun_name_exists "$old"; then
    if ! reason=$(tun_ip link set dev "$new" name "$old" 2>&1) && ! tun_matches "$old" "$index"; then
      # 旧内核只接受 down 状态下的改名。中途失败仍尽量恢复链路状态。
      [[ $reason == *'Device or resource busy'* ]] && tun_matches "$new" "$index" &&
        tun_can_lower "$new" && tun_ip link set dev "$new" down || return 1
      if ! tun_ip link set dev "$new" name "$old"; then
        tun_ip link set dev "$new" up || true
        return 1
      fi
    fi
    tun_is_up "$old" || tun_ip link set dev "$old" up || return 1
  else
    return 1
  fi
  tun_matches "$old" "$index" && tun_is_up "$old"
}

tun_clear_intent() { tun_write_state "$tun_intent_file" '-'; }

tun_recover() {
  local intent boot old new index current pattern
  [[ -e $tun_intent_file || -L $tun_intent_file ]] || return 0
  [[ -f $tun_intent_file && ! -L $tun_intent_file ]] || return 1
  IFS= read -r -n 90 intent < "$tun_intent_file" || return 1
  [[ $intent != '-' ]] || return 0
  pattern="^([0-9a-f-]{36}) (${tun_name_pattern}) (${tun_name_pattern}) (${tun_index_pattern})$"
  [[ $intent =~ $pattern ]] || return 1
  boot=${BASH_REMATCH[1]} old=${BASH_REMATCH[2]} new=${BASH_REMATCH[3]} index=${BASH_REMATCH[4]}
  IFS= read -r current < /proc/sys/kernel/random/boot_id || return 1
  if [[ $boot == "$current" ]]; then
    current=$(tun_read_name) || return 1
    if [[ $current == "$old" ]]; then
      tun_restore "$old" "$new" "$index" || return 1
    elif [[ $current == "$new" ]]; then
      tun_restore "$new" "$old" "$index" || return 1
    else
      return 1
    fi
  fi
  # 重启后旧网络命名空间的设备已失效，按已提交名称正常准备新设备。
  tun_clear_intent
}
