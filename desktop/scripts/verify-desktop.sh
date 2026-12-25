#!/bin/sh
# End-to-end verification of wovrad + Electron + React against the 100k-block Replica DB:
#  - Verifies renderer sandbox / contextIsolation / no-Node hardening
#  - Reads 100k blocks + explicit gap [99851..=99880] over Unix socket local.proto IPC
#  - Closes Window #1, verifies wovrad stays running with the same PID
#  - Reopens Window #2, verifies history blocks, draft and pending bubble persist
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp_dir=$(mktemp -d /tmp/wovra-desktop-e2e.XXXXXX)
db="$tmp_dir/replica-100k.db"
sock="$tmp_dir/run/wovrad.sock"
sample="$root/ios/WovraApp/Resources/wovra-sample-100k.db"

cleanup() {
  if [ -n "${daemon_pid:-}" ]; then
    kill "$daemon_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

if [ ! -f "$sample" ]; then
  "$root/scripts/cargo" run --release -p wovra-sim -- export-replica \
    --output "$sample" --blocks 100000 --gap 99851-99880
fi
cp "$sample" "$db"

export PATH="$root/.tools/node/bin:$PATH"
export WOVRA_E2E_VERIFY=1
export WOVRA_DB="$db"
export WOVRA_SOCKET="$sock"
export WOVRA_DAEMON_BIN="$root/target/release/wovrad"

out=$("$root/desktop/node_modules/.bin/electron" "$root/desktop" 2>&1) || {
  echo "$out" >&2
  exit 1
}
echo "$out"

line=$(printf "%s\n" "$out" | grep "^WOVRA_DESKTOP_E2E=" | tail -n 1)
if [ -z "$line" ]; then
  echo "Missing WOVRA_DESKTOP_E2E output line" >&2
  exit 1
fi
daemon_pid=$(printf "%s" "${line#WOVRA_DESKTOP_E2E=}" | "$root/scripts/node" -e "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.step1.daemonPid);")
echo "Verified wovrad PID $daemon_pid survived window close/reopen; cleaning up test daemon."
