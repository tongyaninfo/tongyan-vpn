#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

upgrade=false
if [[ $# == 1 && $1 == --upgrade ]]; then
  upgrade=true
elif [[ $# != 0 ]]; then
  fail 'Usage: sudo bash /opt/tongyan-vpn/current/systemd/install.sh [--upgrade]'
fi
if [[ $EUID != 0 || $(uname -s) != Linux ]]; then
  fail 'Run the installer as root on the target Linux host.'
fi

for command in systemctl systemd-analyze systemd-sysusers stat realpath readlink flock; do
  command -v "$command" >/dev/null || fail "Required command not found: $command"
done

current=/opt/tongyan-vpn/current
release=$(realpath -e -- "$current") || fail "Release directory not found: $current"
unit_directory=/etc/systemd/system
socket_unit=tongyan-vpn-tun-rename.socket
daemon_unit=tongyan-vpn-daemon.service
app_units=(tongyan-vpn-api.service "$daemon_unit")
enable_units=("$socket_unit" "${app_units[@]}")
units=("${enable_units[@]}" tongyan-vpn-tun-rename@.service)
unit_sources=()
installed_units=()
sysusers=tongyan-vpn.sysusers.conf
managed_defaults=10-tongyan-vpn-managed.conf
startup_scripts=(prepare-tun.sh prepare-network.sh rename-tun.sh)

# 数据面的 ExecStartPre 以 root 身份运行，版本目录及准备脚本必须由部署管理员控制。
root_controlled() {
  local ownership uid mode
  ownership=$(stat -Lc '%u %a' -- "$1") || return 1
  read -r uid mode <<< "$ownership"
  [[ $uid == 0 ]] && (( (8#$mode & 0022) == 0 ))
}

require_root_control() {
  root_controlled "$1" || fail "Root ownership and no group/other write permissions required: $1"
}

for directory in /opt /opt/tongyan-vpn; do
  [[ -d $directory && ! -L $directory ]] || fail "Expected a deployment directory: $directory"
  require_root_control "$directory"
done
if [[ -L $current ]]; then
  target=$(readlink -- "$current")
  if [[ $target != /* ]]; then
    target=/opt/tongyan-vpn/${target#./}
  fi
  [[ $(stat -c '%u' -- "$current") == 0 && ${target%/} == "$release" ]] ||
    fail "The root-owned $current symlink must point directly to the release directory."
fi
directory=$release
while [[ $directory != / ]]; do
  require_root_control "$directory"
  directory=$(dirname -- "$directory")
done
[[ -d $release/systemd && ! -L $release/systemd ]] || fail 'Missing systemd release directory.'
require_root_control "$release/systemd"

[[ -s $release/VERSION && -x $release/api/Tongyan.Vpn.Api && -x $release/daemon/Tongyan.Vpn.Daemon ]] ||
  fail "Incomplete application release: $release"
[[ -c /dev/net/tun ]] || fail 'The target host must provide the Linux /dev/net/tun character device.'
for file in "${startup_scripts[@]}" tun-control.sh "$sysusers" "$managed_defaults" "${units[@]}"; do
  path=$release/systemd/$file
  [[ -f $path && ! -L $path && -s $path ]] || fail "Missing release file: $file"
  require_root_control "$path"
done
for file in "${startup_scripts[@]}"; do
  [[ -x $release/systemd/$file ]] || fail "Release script is not executable: $file"
done

for directory in /etc /etc/systemd "$unit_directory"; do
  [[ -d $directory && ! -L $directory ]] || fail "Expected a systemd directory: $directory"
  require_root_control "$directory"
done
# 同一主机的首装和换版共用一个锁，避免检查后被另一次安装换掉单元。
exec {install_lock}<"$unit_directory"
flock -n "$install_lock" || fail 'Another Tongyan VPN installation or upgrade is running.'

for unit in "${units[@]}"; do
  unit_sources+=("$release/systemd/$unit")
  path=$unit_directory/$unit
  installed_units+=("$path")
  if [[ -e $path || -L $path ]]; then
    [[ -f $path && ! -L $path ]] || fail "Existing unit is not a regular file: $path"
    require_root_control "$path"
    if [[ $upgrade == false ]] && ! cmp -s -- "$release/systemd/$unit" "$path"; then
      fail "An existing unit differs from the release: $path. Use --upgrade to update it."
    fi
  fi
done

systemd-analyze verify "${unit_sources[@]}" || fail 'Release systemd unit verification failed.'
systemd-sysusers "$release/systemd/$sysusers" || fail 'Dedicated service account setup failed.'
user_id=$(id -u tongyan-vpn)
group=$(getent group tongyan-vpn)
IFS=: read -r _ _ group_id _ <<< "$group"
[[ $user_id != 0 && $group_id != 0 ]] || fail 'The tongyan-vpn service account and group must be unprivileged.'

install_network_defaults() {
  local directory=$unit_directory/$daemon_unit.d path staged
  path=$directory/$managed_defaults
  if [[ ! -e $directory && ! -L $directory ]]; then
    mkdir -m 0755 -- "$directory" || fail "Could not create drop-in directory: $directory"
  fi
  [[ -d $directory && ! -L $directory ]] || fail "Expected a systemd drop-in directory: $directory"
  require_root_control "$directory"
  # 允许部署方预置同名配置。安装器只负责为此前没有配置的首装实例设置默认值。
  if [[ -e $path || -L $path ]]; then return 0; fi
  staged=$(mktemp -- "$directory/.managed.XXXXXXXX") || fail "Could not stage network defaults: $path"
  if ! install -m 0644 -- "$release/systemd/$managed_defaults" "$staged" ||
     ! mv -T -n -- "$staged" "$path" || [[ -e $staged ]]; then
    fail "Could not install network defaults: $path"
  fi
}

# 先保存首装默认值，再安装 Daemon 单元。中途失败时重试不会遗漏该配置。
if [[ $upgrade == false && ! -e $unit_directory/$daemon_unit ]]; then
  install_network_defaults
fi

for unit in "${units[@]}"; do
  path=$unit_directory/$unit
  if ! cmp -s -- "$release/systemd/$unit" "$path"; then
    staged=$(mktemp -- "$unit_directory/.$unit.XXXXXXXX") || fail "Could not stage unit: $unit"
    install -m 0644 -- "$release/systemd/$unit" "$staged" && mv -T -- "$staged" "$path" ||
      fail "Could not install unit: $unit"
  fi
done

retire_legacy_tun_condition() {
  local directory=$unit_directory/tongyan-vpn-daemon.service.d
  local legacy=$directory/20-require-project-tun.conf effective staged
  [[ -e $legacy || -L $legacy ]] || return 0
  if [[ ! -L $directory && -f $legacy && ! -L $legacy && $(stat -c '%h' -- "$legacy") == 1 ]] &&
    root_controlled "$directory" && root_controlled "$legacy"; then
    effective=$(sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' -e '/^[#;]/d' \
      -e 's/^ConditionPathExists[[:space:]]*=[[:space:]]*/ConditionPathExists=/' -- "$legacy") ||
      fail "Could not read legacy TUN condition: $legacy"
    if [[ -z $effective ]]; then return 0; fi
    if [[ $effective == $'[Unit]\nConditionPathExists=/sys/class/net/vpn0/tun_flags' ]]; then
      # 原文留在原文件中，供核对和回退。其他 drop-in 由部署人员维护。
      staged=$(mktemp -- "$directory/.legacy-tun.XXXXXXXX") || fail "Could not stage legacy TUN condition: $legacy"
      if ! { printf '%s\n' '# Disabled by the Tongyan VPN installer. The daemon now prepares the TUN before startup.'
             sed 's/^/# /' -- "$legacy"; } > "$staged" ||
         ! chown --reference="$legacy" -- "$staged" || ! chmod --reference="$legacy" -- "$staged" ||
         ! mv -T -- "$staged" "$legacy"; then
        fail "Could not retire legacy TUN condition: $legacy"
      fi
      printf '%s\n' "Retired the legacy fixed-vpn0 condition, preserving its original contents in $legacy"
      return 0
    fi
  fi
  printf '%s\n' "Review the existing TUN drop-in before retrying if daemon startup is skipped: $legacy" >&2
}

retire_legacy_tun_condition
systemd-analyze verify "${installed_units[@]}" || fail 'Installed systemd unit verification failed.'
systemctl daemon-reload || fail 'Could not reload the installed systemd units.'
systemctl enable "${enable_units[@]}" || fail 'Could not enable the installed systemd units.'

start_unit() {
  local stage=$1 action=$2 unit=$3
  if ! systemctl "$action" "$unit" || ! systemctl is-active --quiet "$unit"; then
    systemctl show "$unit" -p ActiveState -p SubState -p Result -p ConditionResult >&2 || true
    fail "$stage did not reach active state: $unit. Check its systemd journal and drop-ins."
  fi
}

action=start
if [[ $upgrade == true ]]; then action=restart; fi
start_unit 'TUN rename socket' "$action" "$socket_unit"
for unit in "${app_units[@]}"; do
  start_unit 'Application service' "$action" "$unit"
done

printf '%s\n' \
  'Tongyan VPN services are installed and their start jobs succeeded.' \
  'For a new instance, open the management HTTPS setup page and complete the setup wizard.' \
  'Then verify the active VPN port in System Settings and open the Online Sessions page.'
