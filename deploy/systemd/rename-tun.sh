#!/bin/bash
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
source "${BASH_SOURCE[0]%/*}/tun-control.sh"

reply() { printf '%s\n' "$1"; exit 0; }

tun_service_uid=$(id -u tongyan-vpn)
if [[ ${1-} == --recover ]]; then
  # socket 激活的进程可能在改名中途退出，由 systemd 停机钩子恢复已提交名称。
  if tun_control_lock; then tun_recover; fi
  exit
fi

pattern="^rename (${tun_name_pattern}) (${tun_name_pattern}) (${tun_index_pattern})$"
if ! IFS= read -r -t 2 -n 64 request || [[ ! $request =~ $pattern ]]; then
  reply TUN_INVALID_REQUEST
fi
old=${BASH_REMATCH[1]} new=${BASH_REMATCH[2]} index=${BASH_REMATCH[3]}
(( 10#$index <= 2147483647 )) && [[ $old != "$new" ]] || reply TUN_INVALID_REQUEST
tun_control_lock || reply TUN_BUSY
tun_recover || reply TUN_ROLLBACK_FAILED

if ! IFS= read -r -n 17 allowed < "$tun_access_file" || [[ $allowed != 'yes' ]]; then
  reply TUN_NOT_OWNED
fi
current=$(tun_read_name) || reply TUN_PERSIST_FAILED
[[ $old == "$current" ]] && tun_matches "$old" "$index" && tun_is_up "$old" || reply TUN_NOT_OWNED
if [[ -e /sys/class/net/$new ]] || tun_name_exists "$new"; then reply TUN_NAME_IN_USE; fi

IFS= read -r boot < /proc/sys/kernel/random/boot_id || reply TUN_PERSIST_FAILED
tun_write_state "$tun_intent_file" "$boot $old $new $index" || reply TUN_PERSIST_FAILED

rollback() {
  tun_recover || reply TUN_ROLLBACK_FAILED
  reply "$1"
}

# 优先在链路 up 时原地改名，保留 ifindex。仅旧内核明确拒绝时才尝试短暂下线。
if ! reason=$(tun_ip link set dev "$old" name "$new" 2>&1); then
  if [[ $reason == *'Device or resource busy'* ]] && tun_matches "$old" "$index"; then
    tun_can_lower "$old" || rollback TUN_ROUTE_UNSAFE
    tun_ip link set dev "$old" down && tun_matches "$old" "$index" &&
      tun_ip link set dev "$old" name "$new" && tun_matches "$new" "$index" &&
      tun_ip link set dev "$new" up || rollback TUN_RENAME_FAILED
  elif [[ -e /sys/class/net/$new ]] && ! tun_matches "$new" "$index"; then
    rollback TUN_NAME_IN_USE
  else
    rollback TUN_RENAME_FAILED
  fi
fi
tun_matches "$new" "$index" && tun_is_up "$new" || rollback TUN_RENAME_FAILED
tun_write_state "$tun_name_file" "$new" || rollback TUN_PERSIST_FAILED
tun_clear_intent || true # 已提交的名称是恢复依据，遗留的意图记录可由下一次启动清理。
reply OK
