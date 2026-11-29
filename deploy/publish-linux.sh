#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: bash deploy/publish-linux.sh linux-x64|linux-arm64 NEW_OUTPUT_DIRECTORY [--self-contained]" >&2
}

if [[ $# -lt 2 || $# -gt 3 ]]; then
  usage
  exit 2
fi
self_contained=false
if [[ $# == 3 ]]; then
  if [[ $3 != --self-contained ]]; then usage; exit 2; fi
  self_contained=true
fi
case "$1" in
  linux-x64|linux-arm64) rid=$1 ;;
  *) usage; exit 2 ;;
esac
case "$2" in
  /*) output=$2 ;;
  *) output="$PWD/$2" ;;
esac
if [[ -z "$2" || -e "$output" || -L "$output" ]]; then
  echo "Output must be a new directory." >&2
  exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
# 强制从当前项目打包页面，避免将上一次构建的 dist 当作管理台交付。
npm --prefix frontend run build
test -s frontend/dist/index.html

# 已存在的发布目录不会被覆盖。部分步骤失败时保留现场并以非零状态退出。
mkdir -p "$(dirname "$output")"
mkdir "$output"
for component in Api Daemon; do
  case "$component" in
    Api) name=api ;;
    Daemon) name=daemon ;;
  esac
  project="backend/src/Tongyan.Vpn.$component/Tongyan.Vpn.$component.csproj"
  dotnet publish "$project" -c Release -r "$rid" --self-contained "$self_contained" \
    -p:UseAppHost=true -o "$output/$name" --nologo
  test -x "$output/$name/Tongyan.Vpn.$component"
  test -s "$output/$name/Tongyan.Vpn.$component.dll"
  test -s "$output/$name/Tongyan.Vpn.$component.runtimeconfig.json"
  test -s "$output/$name/libe_sqlite3.so"
done
cmp frontend/dist/index.html "$output/api/wwwroot/index.html"
mkdir "$output/systemd"
install -m 0644 deploy/systemd/tongyan-vpn-api.service deploy/systemd/tongyan-vpn-daemon.service \
  deploy/systemd/tongyan-vpn-tun-rename.socket deploy/systemd/tongyan-vpn-tun-rename@.service \
  deploy/systemd/tongyan-vpn.sysusers.conf deploy/systemd/tun-control.sh \
  deploy/systemd/10-tongyan-vpn-managed.conf "$output/systemd/"
install -m 0755 deploy/systemd/install.sh deploy/systemd/prepare-tun.sh deploy/systemd/prepare-network.sh \
  deploy/systemd/rename-tun.sh "$output/systemd/"
cp VERSION "$output/"
printf 'Published %s to %s\n' "$rid" "$output"
